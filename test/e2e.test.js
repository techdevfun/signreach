import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "dist", "cli.js");
const ACTION = join(ROOT, "dist", "action.js");
const fixture = (name) => join(ROOT, "test", "fixtures", name);

function run(args, env = {}) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
  return { code: r.status, out: r.stdout + r.stderr };
}

test("e2e scan exposed fixture: EXPOSED exit 1 with path", () => {
  const r = run(["scan", fixture("exposed-repo")]);
  assert.equal(r.code, 1);
  assert.match(r.out, /verdict: EXPOSED/);
  assert.match(r.out, /RELEASE_SIGNING_KEY/);
  assert.match(r.out, /SR001/);
});

test("e2e scan safe fixture: SAFE exit 0", () => {
  const r = run(["scan", fixture("safe-repo")]);
  assert.equal(r.code, 0);
  assert.match(r.out, /verdict: SAFE/);
});

test("e2e scan at-risk fixture: AT-RISK exit 1, fail-on exposed exit 0", () => {
  assert.equal(run(["scan", fixture("at-risk-repo")]).code, 1);
  const r = run(["scan", fixture("at-risk-repo"), "--fail-on", "exposed"]);
  assert.equal(r.code, 0);
  assert.match(r.out, /AT-RISK/);
});

test("e2e scan unknown fixture: UNKNOWN exit 2", () => {
  const r = run(["scan", fixture("unknown-repo")]);
  assert.equal(r.code, 2);
  assert.match(r.out, /UNKNOWN/);
});

test("e2e hashicorp-shape replay fixture is flagged, names only", () => {
  const r = run(["scan", fixture("hashicorp-shape")]);
  assert.equal(r.code, 1);
  assert.match(r.out, /RELEASE_KEY_PROD/);
  assert.match(r.out, /SR008/);
});

test("e2e scan --json parses and carries verdict", () => {
  const r = run(["scan", fixture("exposed-repo"), "--json"]);
  const parsed = JSON.parse(r.out);
  assert.equal(parsed.verdict, "EXPOSED");
  assert.ok(parsed.paths.length >= 1);
});

test("e2e scan --format markdown is step-summary shaped", () => {
  const r = run(["scan", fixture("exposed-repo"), "--format", "markdown"]);
  assert.match(r.out, /^## signreach: EXPOSED/m);
  assert.match(r.out, /\| critical \| SR00/);
});

test("e2e check one-liner gate", () => {
  const r = run(["check", fixture("safe-repo")]);
  assert.equal(r.code, 0);
  assert.match(r.out, /signreach check: SAFE/);
});

test("e2e init scaffolds config and workflow, idempotent", () => {
  const dir = mkdtempSync(join(tmpdir(), "signreach-init-"));
  const first = run(["init", dir]);
  assert.equal(first.code, 0);
  assert.match(
    readFileSync(join(dir, ".github", "workflows", "signreach.yml"), "utf8"),
    /techdevfun\/signreach/,
  );
  const second = run(["init", dir]);
  assert.match(second.out, /kept existing/);
});

test("e2e explain incident and rules", () => {
  assert.match(run(["explain", "incident"]).out, /HCSEC-2026-64/);
  assert.match(run(["explain", "rules"]).out, /SR001/);
  assert.equal(run(["explain", "nope"]).code, 2);
});

test("e2e self-scan of this repo is SAFE (dogfood)", () => {
  const r = run(["scan", ROOT]);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /verdict: SAFE/);
});

test("e2e action entry writes summary and outputs like the runner", () => {
  const dir = mkdtempSync(join(tmpdir(), "signreach-action-"));
  const summary = join(dir, "summary.md");
  const output = join(dir, "output.txt");
  writeFileSync(summary, "");
  writeFileSync(output, "");
  const r = spawnSync(process.execPath, [ACTION], {
    encoding: "utf8",
    env: {
      ...process.env,
      INPUT_PATH: fixture("exposed-repo"),
      "INPUT_FAIL-ON": "at-risk",
      INPUT_FAIL_ON: "at-risk",
      GITHUB_STEP_SUMMARY: summary,
      GITHUB_OUTPUT: output,
    },
  });
  assert.equal(r.status, 1);
  assert.match(readFileSync(summary, "utf8"), /## signreach: EXPOSED/);
  assert.match(readFileSync(output, "utf8"), /verdict=EXPOSED/);
});

test("e2e action entry on safe fixture exits 0", () => {
  const r = spawnSync(process.execPath, [ACTION], {
    encoding: "utf8",
    env: { ...process.env, INPUT_PATH: fixture("safe-repo") },
  });
  assert.equal(r.status, 0);
});

test("e2e --version and --help", () => {
  assert.match(run(["--version"]).out, /0\.1\.0/);
  assert.match(run(["--help"]).out, /signreach scan/);
});

test("e2e examples scan as documented", () => {
  const exposed = execFileSync(
    process.execPath,
    [CLI, "scan", join(ROOT, "examples", "safe-repo")],
    { encoding: "utf8" },
  );
  assert.match(exposed, /SAFE/);
});

test("e2e CLI runs through a bin symlink (npm bin shape)", async () => {
  const { symlinkSync } = await import("node:fs");
  const dir = mkdtempSync(join(tmpdir(), "signreach-bin-"));
  const link = join(dir, "signreach");
  symlinkSync(CLI, link);
  const r = spawnSync(process.execPath, [link, "--version"], {
    encoding: "utf8",
  });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /0\.1\.0/);
});
