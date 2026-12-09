import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import {
  asArray,
  asRecord,
  asString,
  parseYaml,
  type YamlValue,
} from "./yaml.js";

export type Verdict = "EXPOSED" | "AT-RISK" | "SAFE" | "UNKNOWN";
export type Severity = "critical" | "high" | "medium";

export interface Finding {
  rule: string;
  severity: Severity;
  workflow: string;
  job: string | null;
  message: string;
}

export interface ExposurePath {
  workflow: string;
  job: string;
  triggers: string[];
  permissions: string[];
  secretNames: string[];
  thirdPartyActions: string[];
  signingSteps: string[];
  path: string;
}

export interface ScanResult {
  verdict: Verdict;
  root: string;
  workflowsScanned: number;
  parseErrors: { file: string; error: string }[];
  findings: Finding[];
  paths: ExposurePath[];
}

export interface SignreachConfig {
  ignoreRules: string[];
  allowUnpinned: string[];
}

export const DEFAULT_CONFIG: SignreachConfig = {
  ignoreRules: [],
  allowUnpinned: [],
};

export const UNTRUSTED_TRIGGERS = new Set([
  "pull_request_target",
  "workflow_run",
  "issue_comment",
  "issues",
  "discussion",
  "discussion_comment",
  "pull_request_review",
  "pull_request_review_comment",
]);

const SIGNING_RE =
  /\b(cosign|gpg|sigstore|notary|in-toto|slsa|provenance|attest|signing|sign-blob|sign-file|rpmsign|debsign|jarsigner|codesign)\b/i;
const CURL_SH_RE =
  /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh)\b|\b(sh|bash)\s+<\(\s*(curl|wget)\b/;
const SECRET_RE = /secrets\.([A-Za-z_][A-Za-z0-9_]*)/g;
const SECRET_BRACKET_RE = /secrets\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]/g;
const ALL_SECRETS_RE =
  /toJSON\(\s*secrets\s*\)|secrets\.\*|secrets\[\s*['"]\*['"]\s*\]|secrets\[(?!\s*['"])/i;
// Checkout refs that resolve to pull-request code: the PR head
// (head.sha / head.ref / github.head_ref / workflow_run head), the PR
// merge commit (refs/pull/<n>/merge, merge_commit_sha), and the
// refs/pull/<n>/head form, literal or built from an expression.
const HEAD_REF_RE =
  /pull_request\.head|head_ref|head\.sha|head\.ref|merge_commit_sha|github\.event\.workflow_run\.head|refs\/pull\/(?:[^/\s'"]+|\$\{\{[^}]*\}\})\/(?:\{(?=[^}]*,)[^}]*\b(?:head|merge)\b[^}]*\}|(?:head|merge)\b)/i;
// Checking out the PR head repository (the fork) is the same exposure
// even when the ref itself looks plain, e.g. repository:
// ${{ github.event.pull_request.head.repo.full_name }} with ref: main.
const HEAD_REPO_RE = /pull_request\.head\.repo|head\.repo\b/i;
// The short refspec form used with git fetch: pull/<n>/head (no refs/).
const PULL_REFSPEC_RE =
  /(?:^|[\s'":=+])pull\/(?:[^/\s'":]+|\$\{\{[^}]*\}\})\/(?:\{(?=[^}]*,)[^}]*\b(?:head|merge)\b[^}]*\}|(?:head|merge)\b)/i;

type EnvMap = Map<string, string>;

function envMapOf(v: YamlValue | undefined): EnvMap {
  const out: EnvMap = new Map();
  for (const [k, val] of Object.entries(asRecord(v))) {
    if (
      typeof val === "string" ||
      typeof val === "number" ||
      typeof val === "boolean"
    ) {
      out.set(k, String(val));
    }
  }
  return out;
}

function mergeEnv(base: EnvMap, over: EnvMap): EnvMap {
  const out = new Map(base);
  for (const [k, v] of over) out.set(k, v);
  return out;
}

// Substitute literal env values into ${{ env.X }} / ${{ env['X'] }}
// expressions and $X / ${X} shell variables. Unknown names are left
// untouched, so matrix:/inputs:/computed indirection stays unresolved
// (declared in the README honest limits). Expression substitution is
// iterated so a literal env value referencing another literal env var
// resolves too; shell variables expand in one pass, like the shell.
export function resolveEnv(text: string, env: EnvMap): string {
  let out = text;
  for (let i = 0; i < 4; i++) {
    const next = out
      .replace(
        /\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/g,
        (m, name: string) => env.get(name) ?? m,
      )
      .replace(
        /\$\{\{\s*env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]\s*\}\}/g,
        (m, name: string) => env.get(name) ?? m,
      );
    if (next === out) break;
    out = next;
  }
  return out.replace(
    /\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (m, braced: string | undefined, plain: string | undefined) => {
      const name = braced ?? plain ?? "";
      return env.get(name) ?? m;
    },
  );
}

// Shell variant: $X inside single quotes does not expand in the shell,
// so leave single-quoted spans untouched.
function resolveEnvShell(text: string, env: EnvMap): string {
  return text
    .split(/('[^']*')/g)
    .map((part) =>
      part.startsWith("'") && part.endsWith("'") && part.length > 1
        ? part
        : resolveEnv(part, env),
    )
    .join("");
}

function isPrCodeRef(text: string): boolean {
  return HEAD_REF_RE.test(text) || PULL_REFSPEC_RE.test(text);
}

// Remove a trailing shell comment (# preceded by whitespace, outside
// quotes) so a mention in a comment is not counted as a checkout.
// Backslash escapes the next character outside single quotes, so an
// escaped quote does not open a quoted span and \# is not a comment.
function stripShellComment(segment: string): string {
  let quote: string | null = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i] as string;
    if (quote === "'") {
      if (ch === "'") quote = null;
    } else if (ch === "\\") {
      i++;
    } else if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(segment[i - 1] as string))) {
      return segment.slice(0, i);
    }
  }
  return segment;
}

// Join backslash-newline line continuations the way the shell does,
// before any segment splitting: the pair is removed outside quotes
// and inside double quotes, but stays literal inside single quotes
// and does not extend a comment onto the next line. An escaped
// backslash (\\ at end of line) is not a continuation. Spaces after
// the newline are preserved, so an indented continuation line keeps
// its separating whitespace.
export function joinLineContinuations(run: string): string {
  let out = "";
  let quote: string | null = null;
  let comment = false;
  for (let i = 0; i < run.length; i++) {
    const ch = run[i] as string;
    const next = run[i + 1] ?? "";
    if (comment) {
      out += ch;
      if (ch === "\n") comment = false;
    } else if (quote === "'") {
      out += ch;
      if (ch === "'") quote = null;
    } else if (ch === "\\") {
      if (next === "\n") {
        i++;
      } else if (next === "\r" && run[i + 2] === "\n") {
        i += 2;
      } else if (next) {
        out += ch + next;
        i++;
      } else {
        out += ch;
      }
    } else if (quote) {
      out += ch;
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      out += ch;
    } else if (
      ch === "#" &&
      (out === "" || /[\s;|&()]/.test(out[out.length - 1] as string))
    ) {
      comment = true;
      out += ch;
    } else {
      out += ch;
    }
  }
  return out;
}

// Strip wrappers that still leave the real command in command position.
// This is pattern matching over an enumerated list of bash constructs,
// not a full bash parser (see the README honest limits for the list and
// for what is deliberately not followed). Covered here: subshell and
// brace-group openers, if/then/elif/else/while/until/do, !, case branch
// patterns (including alternation leftovers, quoted and extglob
// patterns), function definitions (f() { ...; }, function f { ...; },
// function f() { ...; }, subshell or case bodies), coproc (plain and
// named), leading redirections, env assignments, and the prefix
// wrappers sudo/env/command/time/xargs/exec/nohup/nice/stdbuf/setsid/
// ionice/taskset/chrt/timeout. Wrappers that take a script as an
// argument (flock -c, watch, trap, env -S, find -exec) are handled in
// segmentChecksOutPrCode, so they are not stripped here; env is left
// intact when keepScriptWrappers is set so env -S stays visible.
const ASSIGN_TOKEN = String.raw`[A-Za-z_][A-Za-z0-9_]*\+?=(?:[^\s'"]+|"[^"]*"|'[^']*')*`;
function commandPosition(segment: string, keepScriptWrappers = false): string {
  let s = segment.trim();
  for (let i = 0; i < 16; i++) {
    const before = s;
    s = s.replace(/^[({!]\s*/, "");
    s = s.replace(/^\)\s*/, "");
    s = s.replace(/^(?:then|do|else|if|elif|while|until)\s+/, "");
    // Function definitions: the body command follows the header.
    s = s.replace(/^function\s+[A-Za-z_][A-Za-z0-9_-]*\s*(?:\(\s*\))?\s*/, "");
    s = s.replace(/^[A-Za-z_][A-Za-z0-9_-]*\s*\(\s*\)\s*/, "");
    // Case header, then the branch pattern up to its closing paren.
    // A pattern token carries no unquoted space, so an echo mention
    // (echo foo) git ...) never matches the pattern strip.
    s = s.replace(
      /^case\s+(?:\$\([^)]*\)|"[^"]*"|'[^']*'|[^\s;]+)\s+in\b\s*/,
      "",
    );
    s = s.replace(/^[+*?@!]\([^)]*\)\)\s*/, "");
    s = s.replace(/^(?:"[^"]*"|'[^']*'|[^\s()'"]+)\)\s*/, "");
    // Coproc: named form only when a brace group or subshell follows,
    // otherwise the next word is the command itself.
    s = s.replace(/^coproc\s+[A-Za-z_][A-Za-z0-9_-]*\s+(?=[({])/, "");
    s = s.replace(/^coproc\s+/, "");
    s = s.replace(/^(?:\d*(?:>>?|<<?<?)|&>>?)\s*\S+\s+/, "");
    s = s.replace(new RegExp(`^${ASSIGN_TOKEN}\\s+`), "");
    s = s.replace(
      /^sudo\s+(?:-(?:u|g|h|p|C|T|D|R)\s+\S+\s+|--(?:user|group|host|prompt|chdir|close-from|command-timeout|other-user|role|type)(?:=|\s+)\S+\s+|-\S+\s+|--\s+)*/,
      "",
    );
    s = s.replace(/^(?:command|time)\s+(?:-\S+\s+|--\s+)*/, "");
    if (!keepScriptWrappers) {
      s = s.replace(
        /^env\s+(?:-(?:u|C)\s+\S+\s+|--(?:unset|chdir|block-signal|default-signal|ignore-signal)(?:=|\s+)\S+\s+|-\S+\s+|--\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*/,
        "",
      );
    }
    s = s.replace(
      /^xargs\s+(?:-[adEILnPs]\s+\S+\s+|--(?:arg-file|delimiter|eof|max-args|max-chars|max-lines|max-procs|replace)(?:=|\s+)\S+\s+|-\S+\s+|--\s+)*/,
      "",
    );
    s = s.replace(/^exec\s+(?:-a\s+\S+\s+|-\S+\s+|--\s+)*/, "");
    s = s.replace(
      /^nice\s+(?:-n\s+\S+\s+|--adjustment(?:=|\s+)\S+\s+|-\S+\s+|--\s+)*/,
      "",
    );
    s = s.replace(
      /^stdbuf\s+(?:-[ioe]\s+\S+\s+|--(?:input|output|error)(?:=|\s+)\S+\s+|-\S+\s+|--\s+)*/,
      "",
    );
    s = s.replace(/^(?:nohup|setsid)\s+(?:-\S+\s+|--\s+)*/, "");
    s = s.replace(
      /^ionice\s+(?:-[cnp]\s+\S+\s+|--(?:class|classdata|pid)(?:=|\s+)\S+\s+|-\S+\s+|--\s+)*/,
      "",
    );
    s = s.replace(
      /^taskset\s+(?:-c\s+\S+\s+|--cpu-list(?:=|\s+)\S+\s+|-\S+\s+|--\s+)*(?:[0-9][0-9a-fx,-]*\s+)?/,
      "",
    );
    s = s.replace(/^chrt\s+(?:-\S+\s+|--\s+)*[0-9]+\s+/, "");
    s = s.replace(
      /^timeout\s+(?:-(?:k|s)\s+\S+\s+|--(?:kill-after|signal)(?:=|\s+)\S+\s+|-\S+\s+|--\s+)*[0-9][0-9.]*[smhd]?\s+/,
      "",
    );
    if (s === before) break;
  }
  return s;
}

// Dequote a leading shell word ('gh', "git", g\h, $'gh', /usr/bin/git)
// so quoted, escaped and absolute-path command names still match.
// Only a word that dequotes to a single bare token is rewritten; a
// quoted phrase with spaces stays untouched.
function dequoteWord(word: string): string | null {
  let out = "";
  for (let i = 0; i < word.length; i++) {
    const ch = word[i] as string;
    if (ch === "\\" && i + 1 < word.length) {
      out += word[i + 1];
      i++;
    } else if (ch === "'" || ch === '"') {
      const end = word.indexOf(ch, i + 1);
      if (end < 0) return null;
      out += word.slice(i + 1, end);
      i = end;
    } else if (ch === "$" && (word[i + 1] === "'" || word[i + 1] === '"')) {
      // ANSI-C / locale quoting prefix: $'gh' is the word gh.
      continue;
    } else {
      out += ch;
    }
  }
  if (!out || /\s/.test(out)) return null;
  return out;
}

// Normalize the first few words of a command (command + subcommands)
// through dequoteWord, keeping the remainder byte-identical.
function normalizeLeadingWords(cmd: string): string {
  let rest = cmd;
  const words: string[] = [];
  for (let n = 0; n < 3; n++) {
    const m = rest.match(/^(?:[^\s'"]+|"[^"]*"|'[^']*')+/);
    if (!m) break;
    const raw = m[0];
    let word = dequoteWord(raw) ?? raw;
    if (n === 0 && word.startsWith("/") && word.includes("/", 1)) {
      word = word.slice(word.lastIndexOf("/") + 1);
    }
    words.push(word);
    rest = rest.slice(raw.length);
    const sep = rest.match(/^\s+/);
    if (!sep) break;
    rest = rest.slice(sep[0].length);
    if (!rest) break;
  }
  return words.length ? words.join(" ") + (rest ? ` ${rest}` : "") : cmd;
}

function segmentChecksOutPrCode(segment: string, env: EnvMap): boolean {
  const cleaned = stripShellComment(segment).trim();
  if (!cleaned) return false;
  // Command substitution executes even inside echo/assignments:
  // echo $(gh pr checkout 1) really checks out. Single-quoted text
  // does not execute, so drop it before looking for substitutions.
  const noSingle = cleaned.replace(/'[^']*'/g, "''");
  for (const m of noSingle.matchAll(/\$\(([^()]*)\)|`([^`]*)`/g)) {
    const inner = m[1] ?? m[2] ?? "";
    if (inner && shellChecksOutPrCode(inner, env)) return true;
  }
  // Process substitution <(...) / >(...) executes its contents too,
  // but not inside quotes, so drop double-quoted spans as well here.
  const noQuoted = noSingle.replace(/"[^"]*"/g, '""');
  for (const m of noQuoted.matchAll(/[<>]\(([^()]*)\)/g)) {
    const inner = m[1] ?? "";
    if (inner && shellChecksOutPrCode(inner, env)) return true;
  }
  const resolved = resolveEnvShell(cleaned, env);
  const cmd = normalizeLeadingWords(commandPosition(resolved));
  // Wrappers that take a script as an argument: check the nested
  // script. These run on a variant that leaves env/flock/watch/trap/
  // find/pwsh/cmd intact (other wrappers such as sudo/timeout are
  // already stripped by then).
  const kept = normalizeLeadingWords(commandPosition(resolved, true));
  const scriptArg =
    kept.match(/^trap\s+(?!-p\b)(?:--\s+|-\w+\s+)*(?:"([^"]*)"|'([^']*)')/) ??
    kept.match(
      /^flock\s+(?:\S+\s+)*?(?:-c\s+|--command(?:=|\s+))(?:"([^"]*)"|'([^']*)')/,
    ) ??
    kept.match(
      /^env\s+(?:\S+\s+)*?(?:-S|--split-string)(?:=|\s*)(?:"([^"]*)"|'([^']*)')/,
    ) ??
    kept.match(
      /^(?:pwsh|powershell)(?:\.exe)?\s+(?:-\w+(?:\s+\S+)?\s+)*?-(?:Command|c)\s+(?:"([^"]*)"|'([^']*)'|(.+))$/i,
    ) ??
    kept.match(/^cmd(?:\.exe)?\s+\/[ck]\s+(?:"([^"]*)"|(.+))$/i);
  if (scriptArg) {
    const inner = scriptArg[1] ?? scriptArg[2] ?? scriptArg[3] ?? "";
    if (inner && shellChecksOutPrCode(inner, env)) return true;
  }
  // flock <file> <command...> runs the command under a lock.
  const flockCmd = kept.match(/^flock\s+(?:-\S+\s+|--\s+)*\S+\s+(.+)$/);
  if (
    flockCmd &&
    !/\s-c\s|--command/.test(kept) &&
    shellChecksOutPrCode(flockCmd[1] as string, env)
  ) {
    return true;
  }
  // watch runs its argument through a shell, quoted or bare.
  const watchCmd = kept.match(
    /^watch\s+(?:-n\s+\S+\s+|--interval(?:=|\s+)\S+\s+|-\S+\s+|--\s+)*(?:"([^"]*)"|'([^']*)'|(.+))$/,
  );
  if (watchCmd) {
    const inner = watchCmd[1] ?? watchCmd[2] ?? watchCmd[3] ?? "";
    if (inner && shellChecksOutPrCode(inner, env)) return true;
  }
  // find -exec / -execdir runs the command after the flag.
  if (/^find\b/.test(kept)) {
    for (const m of kept.matchAll(
      /\s-exec(?:dir)?\s+([^;]+?)(?:\\;|\s\+|$)/g,
    )) {
      const inner = (m[1] ?? "").replace(/\\$/, "").trim();
      if (inner && shellChecksOutPrCode(inner, env)) return true;
    }
  }
  // bash -c "..." / sh -c '...' / bash <<< "..." / eval "..." and the
  // unquoted eval form: check the nested script.
  const nested = cmd.match(
    /^(?:bash|sh|zsh|dash|ksh|ash)\s+(?:(?:-\w+\s+)*-\w*c\w*\s*(?:-\w+\s+)*|(?:-\w+\s+)*<<<\s*)(?:"([^"]*)"|'([^']*)')/,
  );
  if (nested) {
    const inner = nested[1] ?? nested[2] ?? "";
    if (inner && shellChecksOutPrCode(inner, env)) return true;
  }
  const evalArg = cmd.match(/^eval\s+(?:"([^"]*)"|'([^']*)'|(.+))$/);
  if (evalArg) {
    const inner = evalArg[1] ?? evalArg[2] ?? evalArg[3] ?? "";
    if (inner && shellChecksOutPrCode(inner, env)) return true;
  }
  // gh pr checkout always materializes PR code, whatever the argument.
  if (
    /^gh\s+(?:--repo(?:=|\s+)\S+\s+|-R\s+\S+\s+|--hostname(?:=|\s+)\S+\s+)*pr\s+checkout\b/.test(
      cmd,
    )
  ) {
    return true;
  }
  const git = cmd.match(
    /^git\s+(?:(?:-C|-c|--git-dir|--work-tree|--namespace|--exec-path|--config-env)(?:=|\s+)\S+\s+|--[a-z][a-z-]*\s+|-[a-zA-Z]\s+)*(fetch|checkout|switch|pull|merge|reset|cherry-pick)\b(.*)$/,
  );
  if (git && isPrCodeRef(git[2] ?? "")) return true;
  return false;
}

// Does a run: script check out pull-request code in the shell?
// Only commands in command position count: mentions inside echo,
// printf, grep arguments or comments do not. Simple literal shell
// assignments earlier in the same script (R=refs/pull/123/head) are
// resolved for later $R uses; values computed at runtime are not.
// Split a script into command segments on newline/;/&&/||/|/|& and on
// a background & (which also covers the case fallthroughs ;& and
// ;;&), but not on separators inside quotes (bash -c "a; b" stays one
// segment), not on redirection forms (&>file, 2>&1, >&2), and not on
// & inside ${...} or $((...)) expansions.
function splitShellSegments(run: string): string[] {
  const out: string[] = [];
  let quote: string | null = null;
  let cur = "";
  let braceDepth = 0;
  let arithDepth = 0;
  for (let i = 0; i < run.length; i++) {
    const ch = run[i] as string;
    const next = run[i + 1] ?? "";
    if (quote === "'") {
      cur += ch;
      if (ch === "'") quote = null;
    } else if (ch === "\\" && next) {
      // Escaped character is literal: \; does not separate commands
      // and \' does not open a quoted span.
      cur += ch + next;
      i++;
    } else if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
    } else if (ch === "#" && (cur === "" || /\s$/.test(cur))) {
      // Comment runs to end of line; its quotes/separators are inert.
      while (i < run.length && run[i] !== "\n") i++;
      out.push(cur);
      cur = "";
    } else if (
      ch === "\n" ||
      (ch === ";" && braceDepth === 0 && arithDepth === 0)
    ) {
      out.push(cur);
      cur = "";
    } else if (
      braceDepth === 0 &&
      arithDepth === 0 &&
      ((ch === "&" && next === "&") || (ch === "|" && next === "|"))
    ) {
      out.push(cur);
      cur = "";
      i++;
    } else if (ch === "|" && braceDepth === 0 && arithDepth === 0) {
      // Plain pipe, and |& (pipe stderr too) as one separator.
      out.push(cur);
      cur = "";
      if (next === "&") i++;
    } else if (
      ch === "&" &&
      braceDepth === 0 &&
      arithDepth === 0 &&
      next !== ">" &&
      !/[<>]$/.test(cur)
    ) {
      // Background separator. &>file and 2>&1 / >&2 are redirections,
      // handled by the next/previous character guards above.
      out.push(cur);
      cur = "";
    } else {
      if (ch === "$" && next === "{") braceDepth++;
      else if (ch === "}" && braceDepth > 0) braceDepth--;
      else if (ch === "$" && next === "(" && run[i + 2] === "(") {
        arithDepth++;
      } else if (ch === ")" && next === ")" && arithDepth > 0) {
        arithDepth--;
      }
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

// Parse a pure assignment segment: one or more NAME=value / NAME+=value
// pairs, optionally after export/declare/readonly/typeset/local (with
// flags). Values may concatenate bare, single-quoted and double-quoted
// spans (R=refs/pull/123/"head"). Returns null when the segment is not
// only assignments. Single-quoted spans stay literal; double-quoted
// and bare spans expand variables known so far, like the shell.
function parseAssignments(
  segment: string,
  env: EnvMap,
): { name: string; value: string; append: boolean }[] | null {
  let s = stripShellComment(segment).trim();
  const keyword = s.match(
    /^(?:export|declare|readonly|typeset|local)(?:\s+-\w+)*\s+/,
  );
  if (keyword) s = s.slice(keyword[0].length);
  const out: { name: string; value: string; append: boolean }[] = [];
  while (s) {
    const head = s.match(/^([A-Za-z_][A-Za-z0-9_]*)(\+?)=/);
    if (!head) return null;
    s = s.slice(head[0].length);
    let value = "";
    while (s && !/\s/.test(s[0] as string)) {
      const ch = s[0] as string;
      if (ch === "'" || ch === '"') {
        const end = s.indexOf(ch, 1);
        if (end < 0) return null;
        const span = s.slice(1, end);
        value +=
          ch === "'"
            ? span
            : resolveEnvShell(span.replace(/\\\$/g, "\u0000"), env)
                .split("\u0000")
                .join("$");
        s = s.slice(end + 1);
      } else {
        const bare = s.match(/^(?:\\.|[^\s'"])+/);
        if (!bare) return null;
        value += resolveEnvShell(bare[0].replace(/\\\$/g, "\u0000"), env)
          .replace(/\\(.)/g, "$1")
          .split("\u0000")
          .join("$");
        s = s.slice(bare[0].length);
      }
    }
    out.push({
      name: head[1] as string,
      value,
      append: head[2] === "+",
    });
    s = s.trimStart();
  }
  return out.length ? out : null;
}

export function shellChecksOutPrCode(run: string, env: EnvMap): boolean {
  const local = new Map(env);
  // Line continuations join first, quote-aware, so a checkout split
  // across lines (git fetch origin \ <newline> refs/pull/123/head, or
  // an assignment split mid-value) is one command again.
  const segments = splitShellSegments(joinLineContinuations(run));
  for (const segment of segments) {
    if (segmentChecksOutPrCode(segment, local)) return true;
    // Literal for/select loop values resolve like assignments:
    // for x in refs/pull/123/head; do git checkout $x; done.
    const loopVar = stripShellComment(segment)
      .trim()
      .match(/^(?:for|select)\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+)$/);
    if (loopVar) {
      local.set(
        loopVar[1] as string,
        resolveEnvShell(loopVar[2] as string, local),
      );
    }
    // Assignments may sit behind a structural prefix in the same
    // segment ({ R=...; }, then R=..., x) R=..., f() { R=...): retry
    // after stripping command-position prefixes. A pure assignment
    // segment parses on the first try, so no assignment is lost to
    // the prefix stripper.
    const assigns =
      parseAssignments(segment, local) ??
      parseAssignments(
        commandPosition(stripShellComment(segment).trim()),
        local,
      );
    if (assigns) {
      for (const a of assigns) {
        local.set(
          a.name,
          a.append ? (local.get(a.name) ?? "") + a.value : a.value,
        );
      }
    }
  }
  return false;
}

export function secretNamesIn(text: string): string[] {
  const names = new Set<string>();
  for (const m of text.matchAll(SECRET_RE)) {
    const name = m[1] as string;
    if (name !== "GITHUB_TOKEN") names.add(name);
  }
  for (const m of text.matchAll(SECRET_BRACKET_RE)) {
    const name = m[1] as string;
    if (name !== "GITHUB_TOKEN") names.add(name);
  }
  // toJSON(secrets), a wildcard, or a dynamic (unquoted) index can reach
  // every secret, so report it as one clearly named all-secrets entry.
  if (ALL_SECRETS_RE.test(text)) names.add("all-secrets");
  return [...names].sort();
}

export function isPinnedSha(uses: string): boolean {
  const at = uses.lastIndexOf("@");
  if (at < 0) return false;
  return /^[0-9a-f]{40}$/i.test(uses.slice(at + 1).trim());
}

export function isThirdParty(uses: string): boolean {
  if (uses.startsWith("./") || uses.startsWith("../")) return false;
  if (uses.startsWith("docker://")) return true;
  const owner = uses.split("/")[0]?.toLowerCase() ?? "";
  return owner !== "actions" && owner !== "github";
}

export function triggersOf(doc: { [key: string]: YamlValue }): string[] {
  const on = doc["on"] ?? doc["true"];
  if (typeof on === "string") return [on];
  if (Array.isArray(on)) {
    return on.filter((v): v is string => typeof v === "string");
  }
  if (on && typeof on === "object") return Object.keys(on);
  return [];
}

export function permissionsOf(v: YamlValue | undefined): string[] | null {
  if (v === undefined) return null;
  if (typeof v === "string") return [v];
  if (v && typeof v === "object" && !Array.isArray(v)) {
    return Object.entries(v).map(([k, val]) => `${k}: ${String(val)}`);
  }
  return [];
}

function writePermissions(perms: string[]): string[] {
  return perms.filter(
    (p) => p === "write-all" || /:\s*write$/.test(p) || p.endsWith(": write"),
  );
}

function collectStrings(v: YamlValue, out: string[]): void {
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) for (const item of v) collectStrings(item, out);
  else if (v && typeof v === "object") {
    for (const val of Object.values(v)) collectStrings(val, out);
  }
}

interface JobInfo {
  name: string;
  record: { [key: string]: YamlValue };
  steps: { [key: string]: YamlValue }[];
  secretNames: string[];
  usesList: string[];
  runTexts: string[];
  signingSteps: string[];
  checkoutHead: boolean;
  secretsInherit: boolean;
  reusableUses: string | null;
}

function analyzeJob(
  name: string,
  job: { [key: string]: YamlValue },
  workflowEnvSecrets: Map<string, string[]>,
  workflowEnv: EnvMap,
): JobInfo {
  const steps = asArray(job["steps"]).map((s) => asRecord(s));
  const allStrings: string[] = [];
  collectStrings(job, allStrings);
  // Workflow-level env is inherited per variable; a job-level env entry
  // with the same name overrides it, so that variable's workflow secret
  // no longer reaches this job.
  const jobEnvKeys = new Set(Object.keys(asRecord(job["env"])));
  const inherited: string[] = [];
  for (const [varName, names] of workflowEnvSecrets) {
    if (!jobEnvKeys.has(varName)) inherited.push(...names);
  }
  const secretNames = [
    ...new Set([...secretNamesIn(allStrings.join("\n")), ...inherited]),
  ].sort();
  const usesList: string[] = [];
  const runTexts: string[] = [];
  const signingSteps: string[] = [];
  let checkoutHead = false;
  // Literal env values resolve for checkout detection, with the same
  // per-variable override order as GitHub: step over job over workflow.
  const jobEnv = mergeEnv(workflowEnv, envMapOf(job["env"]));
  for (const step of steps) {
    const uses = asString(step["uses"]);
    const run = asString(step["run"]);
    const stepName = asString(step["name"]) ?? uses ?? "run step";
    const stepEnv = mergeEnv(jobEnv, envMapOf(step["env"]));
    if (uses) usesList.push(uses);
    if (run) runTexts.push(run);
    const hay = `${uses ?? ""}\n${run ?? ""}\n${stepName}`;
    if (SIGNING_RE.test(hay)) signingSteps.push(stepName);
    if (uses && uses.startsWith("actions/checkout")) {
      const withRec = asRecord(step["with"]);
      const ref = resolveEnv(asString(withRec["ref"]) ?? "", stepEnv);
      const repository = resolveEnv(
        asString(withRec["repository"]) ?? "",
        stepEnv,
      );
      if (isPrCodeRef(ref) || HEAD_REPO_RE.test(repository)) {
        checkoutHead = true;
      }
    }
    if (run && shellChecksOutPrCode(run, stepEnv)) {
      checkoutHead = true;
    }
  }
  const jobUses = asString(job["uses"]);
  return {
    name,
    record: job,
    steps,
    secretNames,
    usesList,
    runTexts,
    signingSteps,
    checkoutHead,
    secretsInherit: asString(job["secrets"]) === "inherit",
    reusableUses: jobUses,
  };
}

export function analyzeWorkflow(
  fileLabel: string,
  doc: { [key: string]: YamlValue },
  config: SignreachConfig,
): { findings: Finding[]; paths: ExposurePath[] } {
  const findings: Finding[] = [];
  const paths: ExposurePath[] = [];
  const triggers = triggersOf(doc);
  const untrusted = triggers.filter((t) => UNTRUSTED_TRIGGERS.has(t));
  const topPerms = permissionsOf(doc["permissions"]);
  // Workflow-level env is inherited by every job, so any secret named
  // there is reachable from each job even if the job never mentions it,
  // unless the job overrides that same variable (see analyzeJob).
  const workflowEnvSecrets = new Map<string, string[]>();
  for (const [varName, value] of Object.entries(asRecord(doc["env"]))) {
    const strings: string[] = [];
    collectStrings(value, strings);
    const names = secretNamesIn(strings.join("\n"));
    if (names.length > 0) workflowEnvSecrets.set(varName, names);
  }
  const workflowEnv = envMapOf(doc["env"]);
  const jobs = asRecord(doc["jobs"]);
  const add = (
    rule: string,
    severity: Severity,
    job: string | null,
    message: string,
  ) => {
    if (!config.ignoreRules.includes(rule)) {
      findings.push({ rule, severity, workflow: fileLabel, job, message });
    }
  };

  for (const [jobName, jobValue] of Object.entries(jobs)) {
    const job = asRecord(jobValue);
    const info = analyzeJob(jobName, job, workflowEnvSecrets, workflowEnv);
    const jobPerms = permissionsOf(job["permissions"]);
    const effectivePerms = jobPerms ?? topPerms;
    const touchesSecrets = info.secretNames.length > 0 || info.secretsInherit;
    const touchesSigning = info.signingSteps.length > 0;
    const thirdParty = info.usesList.filter(isThirdParty);
    const unpinned = thirdParty.filter(
      (u) =>
        !isPinnedSha(u) && !config.allowUnpinned.some((a) => u.startsWith(a)),
    );
    const curlSh = info.runTexts.some((r) => CURL_SH_RE.test(r));

    if (untrusted.length > 0 && info.checkoutHead) {
      add(
        "SR001",
        "critical",
        jobName,
        `untrusted trigger (${untrusted.join(", ")}) checks out pull request code (head or merge ref, actions/checkout or shell) - untrusted code runs with this job's token and secrets`,
      );
    }
    if (untrusted.length > 0 && touchesSecrets) {
      add(
        "SR002",
        "critical",
        jobName,
        `untrusted trigger (${untrusted.join(", ")}) can reach secret names: ${info.secretNames.join(", ") || "(inherited)"}`,
      );
    }
    if (effectivePerms && (touchesSecrets || touchesSigning)) {
      const writes = writePermissions(effectivePerms);
      const excess = writes.filter(
        (w) =>
          w === "write-all" ||
          !/^(contents|packages|id-token|attestations): write$/.test(w),
      );
      if (excess.length > 0) {
        add(
          "SR003",
          "high",
          jobName,
          `excess write permissions in a job touching ${touchesSigning ? "signing" : "secrets"}: ${excess.join(", ")}`,
        );
      }
    }
    if ((touchesSecrets || touchesSigning) && unpinned.length > 0) {
      add(
        "SR004",
        "high",
        jobName,
        `third-party action(s) not pinned to a full commit SHA in a job touching ${touchesSigning ? "signing" : "secrets"}: ${unpinned.join(", ")}`,
      );
    }
    if (touchesSigning && (unpinned.length > 0 || curlSh)) {
      add(
        "SR005",
        "critical",
        jobName,
        `signing step(s) (${info.signingSteps.join(", ")}) share a job with ${curlSh ? "a curl-pipe-to-shell step" : "unpinned third-party action(s)"}`,
      );
    }
    if (effectivePerms === null) {
      add(
        "SR006",
        "medium",
        jobName,
        "no permissions block at workflow or job level - the token falls back to the repository default, which is often permissive",
      );
    }
    if (info.secretsInherit) {
      add(
        "SR007",
        "high",
        jobName,
        `reusable workflow call (${info.reusableUses ?? "unknown"}) uses secrets: inherit - every repository secret is passed, not just the ones it needs`,
      );
    }
    if (curlSh && touchesSecrets) {
      add(
        "SR008",
        "high",
        jobName,
        "curl/wget piped to a shell in a job that references secrets - remote code runs next to secret names: " +
          info.secretNames.join(", "),
      );
    }

    if (touchesSecrets || touchesSigning || untrusted.length > 0) {
      const pathThirdParty =
        info.reusableUses &&
        isThirdParty(info.reusableUses) &&
        !thirdParty.includes(info.reusableUses)
          ? [...thirdParty, info.reusableUses]
          : thirdParty;
      const path = [
        triggers.join("+") || "(no trigger)",
        `${fileLabel}/${jobName}`,
        `perms[${(effectivePerms ?? ["(default)"]).join(", ")}]`,
        `secrets[${info.secretNames.join(", ") || "none named"}]`,
        `third-party[${pathThirdParty.join(", ") || "none"}]`,
        `signing[${info.signingSteps.join(", ") || "none"}]`,
      ].join(" -> ");
      paths.push({
        workflow: fileLabel,
        job: jobName,
        triggers,
        permissions: effectivePerms ?? ["(default)"],
        secretNames: info.secretNames,
        thirdPartyActions: pathThirdParty,
        signingSteps: info.signingSteps,
        path,
      });
    }
  }
  return { findings, paths };
}

export function verdictOf(
  findings: Finding[],
  workflowsScanned: number,
  parseErrorCount: number,
): Verdict {
  if (workflowsScanned === 0) return "UNKNOWN";
  if (findings.some((f) => f.severity === "critical")) return "EXPOSED";
  if (findings.length > 0) return "AT-RISK";
  if (parseErrorCount > 0) return "UNKNOWN";
  return "SAFE";
}

export function exitCodeOf(verdict: Verdict, failOn: string): number {
  if (verdict === "UNKNOWN") return 2;
  if (verdict === "EXPOSED") return 1;
  if (verdict === "AT-RISK") return failOn === "exposed" ? 0 : 1;
  return 0;
}

export function loadConfig(root: string): SignreachConfig {
  const file = join(root, "signreach.json");
  if (!existsSync(file)) return { ...DEFAULT_CONFIG };
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as Partial<
      Record<string, unknown>
    >;
    return {
      ignoreRules: Array.isArray(parsed["ignoreRules"])
        ? parsed["ignoreRules"].filter(
            (v): v is string => typeof v === "string",
          )
        : [],
      allowUnpinned: Array.isArray(parsed["allowUnpinned"])
        ? parsed["allowUnpinned"].filter(
            (v): v is string => typeof v === "string",
          )
        : [],
    };
  } catch (err) {
    console.error(
      `signreach: warning: could not parse ${file} (${err instanceof Error ? err.message : String(err)}); using default config`,
    );
    return { ...DEFAULT_CONFIG };
  }
}

export function scanRoot(
  root: string,
  config: SignreachConfig = loadConfig(root),
): ScanResult {
  const wfDir = join(root, ".github", "workflows");
  const findings: Finding[] = [];
  const paths: ExposurePath[] = [];
  const parseErrors: { file: string; error: string }[] = [];
  let scanned = 0;
  if (existsSync(wfDir)) {
    const files = readdirSync(wfDir)
      .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
      .sort();
    for (const file of files) {
      const label = relative(root, join(wfDir, file));
      try {
        const doc = parseYaml(readFileSync(join(wfDir, file), "utf8"));
        const record = asRecord(doc);
        if (Object.keys(record).length === 0) {
          parseErrors.push({ file: label, error: "empty or non-mapping YAML" });
          continue;
        }
        scanned++;
        const r = analyzeWorkflow(label, record, config);
        findings.push(...r.findings);
        paths.push(...r.paths);
      } catch (err) {
        parseErrors.push({
          file: label,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }
  return {
    verdict: verdictOf(findings, scanned, parseErrors.length),
    root,
    workflowsScanned: scanned,
    parseErrors,
    findings,
    paths,
  };
}
