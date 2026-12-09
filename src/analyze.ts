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
  for (const step of steps) {
    const uses = asString(step["uses"]);
    const run = asString(step["run"]);
    const stepName = asString(step["name"]) ?? uses ?? "run step";
    if (uses) usesList.push(uses);
    if (run) runTexts.push(run);
    const hay = `${uses ?? ""}\n${run ?? ""}\n${stepName}`;
    if (SIGNING_RE.test(hay)) signingSteps.push(stepName);
    if (uses && uses.startsWith("actions/checkout")) {
      const withRec = asRecord(step["with"]);
      const ref = asString(withRec["ref"]) ?? "";
      const repository = asString(withRec["repository"]) ?? "";
      if (HEAD_REF_RE.test(ref) || HEAD_REPO_RE.test(repository)) {
        checkoutHead = true;
      }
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
    const info = analyzeJob(jobName, job, workflowEnvSecrets);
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
        `untrusted trigger (${untrusted.join(", ")}) checks out pull request code (head or merge ref) - untrusted code runs with this job's token and secrets`,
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
