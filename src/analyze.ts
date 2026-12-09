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
  /pull_request\.head|head_ref|head\.sha|head\.ref|merge_commit_sha|github\.event\.workflow_run\.head|refs\/pull\/(?:[^/\s'"]+|\$\{\{[^}]*\}\})\/(?:head|merge)\b/i;
// Checking out the PR head repository (the fork) is the same exposure
// even when the ref itself looks plain, e.g. repository:
// ${{ github.event.pull_request.head.repo.full_name }} with ref: main.
const HEAD_REPO_RE = /pull_request\.head\.repo|head\.repo\b/i;
// The short refspec form used with git fetch: pull/<n>/head (no refs/).
const PULL_REFSPEC_RE =
  /(?:^|[\s'":=+])pull\/(?:[^/\s'":]+|\$\{\{[^}]*\}\})\/(?:head|merge)\b/i;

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
function stripShellComment(segment: string): string {
  let quote: string | null = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i] as string;
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(segment[i - 1] as string))) {
      return segment.slice(0, i);
    }
  }
  return segment;
}

// Strip wrappers that still leave the real command in command position:
// subshell parens, then/do/else, !, env assignments, sudo/env/command/
// time/xargs prefixes.
function commandPosition(segment: string): string {
  let s = segment.trim();
  for (let i = 0; i < 8; i++) {
    const before = s;
    s = s.replace(/^[({!]\s*/, "");
    s = s.replace(/^(?:then|do|else)\s+/, "");
    s = s.replace(/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+/, "");
    s = s.replace(/^(?:sudo|command|time)\s+(?:-\S+\s+)*/, "");
    s = s.replace(/^env\s+(?:-\S+\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*/, "");
    s = s.replace(/^xargs\s+(?:-[nPILsE]\s+\S+\s+|-\S+\s+)*/, "");
    if (s === before) break;
  }
  return s;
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
  const cmd = commandPosition(resolveEnvShell(cleaned, env));
  // bash -c "..." / sh -c '...' / eval "...": check the nested script.
  const nested = cmd.match(
    /^(?:bash|sh|zsh|eval)\s+(?:-c\s+)?(?:"([^"]*)"|'([^']*)')/,
  );
  if (nested) {
    const inner = nested[1] ?? nested[2] ?? "";
    if (inner && shellChecksOutPrCode(inner, env)) return true;
  }
  // gh pr checkout always materializes PR code, whatever the argument.
  if (/^gh\s+pr\s+checkout\b/.test(cmd)) return true;
  const git = cmd.match(
    /^git\s+(?:-C\s+\S+\s+|-c\s+\S+\s+|--git-dir(?:=|\s+)\S+\s+|--work-tree(?:=|\s+)\S+\s+)*(fetch|checkout|switch|pull|merge|reset|cherry-pick)\b(.*)$/,
  );
  if (git && isPrCodeRef(git[2] ?? "")) return true;
  return false;
}

// Does a run: script check out pull-request code in the shell?
// Only commands in command position count: mentions inside echo,
// printf, grep arguments or comments do not. Simple literal shell
// assignments earlier in the same script (R=refs/pull/123/head) are
// resolved for later $R uses; values computed at runtime are not.
// Split a script into command segments on newline/;/&&/||/|, but not
// on separators inside quotes (bash -c "a; b" stays one segment).
function splitShellSegments(run: string): string[] {
  const out: string[] = [];
  let quote: string | null = null;
  let cur = "";
  for (let i = 0; i < run.length; i++) {
    const ch = run[i] as string;
    const next = run[i + 1] ?? "";
    if (quote) {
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
    } else if (ch === "\n" || ch === ";") {
      out.push(cur);
      cur = "";
    } else if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
      out.push(cur);
      cur = "";
      i++;
    } else if (ch === "|") {
      out.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

export function shellChecksOutPrCode(run: string, env: EnvMap): boolean {
  const local = new Map(env);
  const segments = splitShellSegments(run);
  for (const segment of segments) {
    if (segmentChecksOutPrCode(segment, local)) return true;
    const assign = stripShellComment(segment)
      .trim()
      .match(
        /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|'([^']*)'|(\S+))\s*$/,
      );
    if (assign) {
      // Single-quoted values stay literal; double-quoted and bare
      // values expand variables known so far, like the shell.
      const value =
        assign[3] ?? resolveEnvShell(assign[2] ?? assign[4] ?? "", local);
      local.set(assign[1] as string, value);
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
