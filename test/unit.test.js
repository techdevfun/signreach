import assert from "node:assert/strict";
import { test } from "node:test";
import { parseYaml, YamlError } from "../dist/yaml.js";
import {
  analyzeWorkflow,
  exitCodeOf,
  isPinnedSha,
  isThirdParty,
  secretNamesIn,
  triggersOf,
  verdictOf,
} from "../dist/analyze.js";
import { renderMarkdown, renderText } from "../dist/report.js";
import { explain } from "../dist/explain.js";

const cfg = { ignoreRules: [], allowUnpinned: [] };
const wf = (yaml) => analyzeWorkflow("w.yml", parseYaml(yaml), cfg);
const rules = (r) => r.findings.map((f) => f.rule);

test("parser: nested map and list", () => {
  const doc = parseYaml("a:\n  b: 1\n  c:\n    - x\n    - y\n");
  assert.equal(doc.a.b, 1);
  assert.deepEqual(doc.a.c, ["x", "y"]);
});

test("parser: on key stays a string key", () => {
  const doc = parseYaml("on:\n  push:\n    branches: [main]\n");
  assert.deepEqual(triggersOf(doc), ["push"]);
});

test("parser: flow list trigger", () => {
  assert.deepEqual(triggersOf(parseYaml("on: [push, pull_request]\n")), [
    "push",
    "pull_request",
  ]);
});

test("parser: string trigger", () => {
  assert.deepEqual(triggersOf(parseYaml("on: push\n")), ["push"]);
});

test("parser: quoted scalars keep colons", () => {
  const doc = parseYaml('name: "release: prod"\n');
  assert.equal(doc.name, "release: prod");
});

test("parser: block scalar run step", () => {
  const doc = parseYaml("steps:\n  - run: |\n      echo one\n      echo two\n");
  assert.equal(doc.steps[0].run, "echo one\necho two");
});

test("parser: comments stripped, hash in quotes kept", () => {
  const doc = parseYaml('a: "x # y" # comment\nb: 2\n');
  assert.equal(doc.a, "x # y");
  assert.equal(doc.b, 2);
});

test("parser: list of maps with steps", () => {
  const doc = parseYaml(
    "steps:\n  - uses: actions/checkout@v4\n  - name: build\n    run: make\n",
  );
  assert.equal(doc.steps[0].uses, "actions/checkout@v4");
  assert.equal(doc.steps[1].run, "make");
});

test("parser: flow map permissions", () => {
  const doc = parseYaml("permissions: {contents: read}\n");
  assert.equal(doc.permissions.contents, "read");
});

test("parser: anchor raises YamlError (fail closed)", () => {
  assert.throws(() => parseYaml("a: &x 1\nb: *x\n"), YamlError);
});

test("secretNamesIn extracts names only, skips GITHUB_TOKEN", () => {
  assert.deepEqual(
    secretNamesIn("${{ secrets.FOO }} ${{ secrets.GITHUB_TOKEN }}"),
    ["FOO"],
  );
});

test("isPinnedSha requires full 40-hex", () => {
  assert.equal(
    isPinnedSha("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"),
    true,
  );
  assert.equal(isPinnedSha("actions/checkout@v4"), false);
  assert.equal(isPinnedSha("actions/checkout@11bd719"), false);
});

test("isThirdParty: actions/github/local are first-party", () => {
  assert.equal(isThirdParty("actions/checkout@v4"), false);
  assert.equal(isThirdParty("github/codeql-action@v3"), false);
  assert.equal(isThirdParty("./local-action"), false);
  assert.equal(isThirdParty("some-vendor/tool@v1"), true);
  assert.equal(isThirdParty("docker://alpine:3.19"), true);
});

test("SR001+SR002: pull_request_target head checkout with secrets", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: ${{ github.event.pull_request.head.sha }}",
      "      - run: echo hi",
      "        env: {K: '${{ secrets.SIGN_KEY }}'}",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
  assert.ok(rules(r).includes("SR002"));
});

test("SR003: write-all next to secrets", () => {
  const r = wf(
    "on: push\npermissions: write-all\njobs:\n  a:\n    steps:\n      - run: echo ${{ secrets.TOKEN }}\n",
  );
  assert.ok(rules(r).includes("SR003"));
});

test("SR003: narrow write perms for signing are allowed", () => {
  const r = wf(
    [
      "on: push",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    permissions: {contents: write, id-token: write}",
      "    steps:",
      "      - run: cosign sign-blob x.tgz",
      "        env: {K: '${{ secrets.COSIGN_KEY }}'}",
    ].join("\n"),
  );
  assert.ok(!rules(r).includes("SR003"));
});

test("SR004: unpinned third-party next to secrets", () => {
  const r = wf(
    "on: push\npermissions: {contents: read}\njobs:\n  a:\n    steps:\n      - uses: vendor/tool@v1\n        with: {k: '${{ secrets.TOKEN }}'}\n",
  );
  assert.ok(rules(r).includes("SR004"));
});

test("SR004: unpinned first-party without secrets is not flagged", () => {
  const r = wf(
    "on: push\npermissions: {contents: read}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n",
  );
  assert.deepEqual(r.findings, []);
});

test("SR005: signing step with unpinned action is critical", () => {
  const r = wf(
    [
      "on: push",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: vendor/sign@v2",
      "      - run: gpg --detach-sign x.tgz",
    ].join("\n"),
  );
  const f = r.findings.find((x) => x.rule === "SR005");
  assert.equal(f.severity, "critical");
});

test("SR006: missing permissions block", () => {
  const r = wf("on: push\njobs:\n  a:\n    steps:\n      - run: make\n");
  assert.ok(rules(r).includes("SR006"));
});

test("SR007: secrets inherit", () => {
  const r = wf(
    "on: push\npermissions: {contents: read}\njobs:\n  a:\n    uses: octo-org/reusable/.github/workflows/r.yml@v1\n    secrets: inherit\n",
  );
  assert.ok(rules(r).includes("SR007"));
});

test("SR008: curl pipe shell next to secrets", () => {
  const r = wf(
    "on: push\npermissions: {contents: read}\njobs:\n  a:\n    steps:\n      - run: curl -fsSL https://example.invalid/x.sh | sh\n        env: {K: '${{ secrets.TOKEN }}'}\n",
  );
  assert.ok(rules(r).includes("SR008"));
});

test("ignoreRules config suppresses a rule", () => {
  const r = analyzeWorkflow(
    "w.yml",
    parseYaml("on: push\njobs:\n  a:\n    steps:\n      - run: make\n"),
    { ignoreRules: ["SR006"], allowUnpinned: [] },
  );
  assert.deepEqual(r.findings, []);
});

test("allowUnpinned config suppresses SR004 for listed action", () => {
  const r = analyzeWorkflow(
    "w.yml",
    parseYaml(
      "on: push\npermissions: {contents: read}\njobs:\n  a:\n    steps:\n      - uses: vendor/tool@v1\n        with: {k: '${{ secrets.TOKEN }}'}\n",
    ),
    { ignoreRules: [], allowUnpinned: ["vendor/tool@"] },
  );
  assert.ok(!rules(r).includes("SR004"));
});

test("exposure path contains trigger, secret name, signing step", () => {
  const r = wf(
    [
      "on: workflow_run",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - run: cosign sign-blob x.tgz",
      "        env: {K: '${{ secrets.COSIGN_KEY }}'}",
    ].join("\n"),
  );
  assert.equal(r.paths.length, 1);
  assert.match(r.paths[0].path, /workflow_run/);
  assert.match(r.paths[0].path, /COSIGN_KEY/);
  assert.match(r.paths[0].path, /signing\[/);
});

test("verdictOf: critical wins, parse errors fail closed", () => {
  assert.equal(verdictOf([{ severity: "critical" }], 1, 0), "EXPOSED");
  assert.equal(verdictOf([{ severity: "medium" }], 1, 0), "AT-RISK");
  assert.equal(verdictOf([], 1, 1), "UNKNOWN");
  assert.equal(verdictOf([], 0, 0), "UNKNOWN");
  assert.equal(verdictOf([], 2, 0), "SAFE");
});

test("exitCodeOf mapping and fail-on", () => {
  assert.equal(exitCodeOf("SAFE", "at-risk"), 0);
  assert.equal(exitCodeOf("EXPOSED", "exposed"), 1);
  assert.equal(exitCodeOf("AT-RISK", "at-risk"), 1);
  assert.equal(exitCodeOf("AT-RISK", "exposed"), 0);
  assert.equal(exitCodeOf("UNKNOWN", "exposed"), 2);
});

test("renderText and renderMarkdown show verdict and paths", () => {
  const result = {
    verdict: "EXPOSED",
    root: ".",
    workflowsScanned: 1,
    parseErrors: [],
    findings: [
      {
        rule: "SR002",
        severity: "critical",
        workflow: "w.yml",
        job: "a",
        message: "untrusted trigger can reach secret names: TOKEN",
      },
    ],
    paths: [
      {
        workflow: "w.yml",
        job: "a",
        triggers: ["issue_comment"],
        permissions: ["contents: read"],
        secretNames: ["TOKEN"],
        thirdPartyActions: [],
        signingSteps: [],
        path: "issue_comment -> w.yml/a -> secrets[TOKEN]",
      },
    ],
  };
  assert.match(renderText(result), /EXPOSED/);
  assert.match(renderMarkdown(result), /## signreach: EXPOSED/);
  assert.match(renderMarkdown(result), /SR002/);
});

test("explain incident separates researcher claim and vendor statement", () => {
  const text = explain("incident");
  assert.match(text, /HCSEC-2026-64/);
  assert.match(text, /Researcher claim/);
  assert.match(text, /Vendor statement/);
  assert.match(text, /no\s+evidence the key was compromised/);
});

test("explain unknown topic returns null", () => {
  assert.equal(explain("nope"), null);
});

test("secretNamesIn: bracket syntax, single and double quotes", () => {
  assert.deepEqual(
    secretNamesIn("${{ secrets['SIGNING_KEY'] }} ${{ secrets[\"OTHER\"] }}"),
    ["OTHER", "SIGNING_KEY"],
  );
  assert.deepEqual(secretNamesIn("${{ secrets['GITHUB_TOKEN'] }}"), []);
});

test("secretNamesIn: toJSON(secrets) is all-secrets", () => {
  assert.deepEqual(secretNamesIn("${{ toJSON(secrets) }}"), ["all-secrets"]);
});

test("SR002: bracket secret under pull_request_target", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - run: echo hi",
      "        env: {K: \"${{ secrets['SIGNING_KEY'] }}\"}",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR002"));
  assert.match(r.paths[0].path, /SIGNING_KEY/);
});

test("SR002: toJSON(secrets) under pull_request_target", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - run: echo hi",
      "        env: {ALL: '${{ toJSON(secrets) }}'}",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR002"));
  assert.match(r.paths[0].path, /all-secrets/);
});

test("SR002: workflow-level env secret inherited by job", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "env: {KEY: '${{ secrets.SIGNING_KEY }}'}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - run: echo hi",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR002"));
  assert.match(r.paths[0].path, /SIGNING_KEY/);
});

test("SR001: checkout refs/pull/<n>/head under pull_request_target", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: refs/pull/${{ github.event.pull_request.number }}/head",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout literal refs/pull/123/head", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with: {ref: refs/pull/123/head}",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout literal refs/pull/123/merge", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with: {ref: refs/pull/123/merge}",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout refs/pull/<n>/merge from expression", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: refs/pull/${{ github.event.pull_request.number }}/merge",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout merge_commit_sha under pull_request_target", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: ${{ github.event.pull_request.merge_commit_sha }}",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout PR head repository with plain ref", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          repository: ${{ github.event.pull_request.head.repo.full_name }}",
      "          ref: main",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout github.head_ref under pull_request_target", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with: {ref: '${{ github.head_ref }}'}",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR002: job env override drops inherited workflow secret", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "env: {KEY: '${{ secrets.SIGNING_KEY }}'}",
      "jobs:",
      "  a:",
      "    env: {KEY: plain-value}",
      "    steps:",
      "      - run: echo hi",
    ].join("\n"),
  );
  assert.ok(!rules(r).includes("SR002"));
});

test("SR002: overriding one workflow env var keeps the other", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "env: {KEY: '${{ secrets.SIGNING_KEY }}', OTHER: '${{ secrets.OTHER_KEY }}'}",
      "jobs:",
      "  a:",
      "    env: {KEY: plain-value}",
      "    steps:",
      "      - run: echo hi",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR002"));
  assert.match(r.paths[0].path, /OTHER_KEY/);
  assert.doesNotMatch(r.paths[0].path, /SIGNING_KEY/);
});

test("exposure path: job-level reusable uses in third-party", () => {
  const r = wf(
    "on: push\npermissions: {contents: read}\njobs:\n  a:\n    uses: octo-org/reusable/.github/workflows/r.yml@v1\n    secrets: inherit\n",
  );
  assert.equal(r.paths.length, 1);
  assert.match(
    r.paths[0].path,
    /third-party\[octo-org\/reusable\/\.github\/workflows\/r\.yml@v1\]/,
  );
  assert.deepEqual(r.paths[0].thirdPartyActions, [
    "octo-org/reusable/.github/workflows/r.yml@v1",
  ]);
});

test("loadConfig warns on stderr when JSON is broken", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { loadConfig } = await import("../dist/analyze.js");
  const dir = mkdtempSync(join(tmpdir(), "signreach-cfg-"));
  writeFileSync(join(dir, "signreach.json"), "{not json");
  const seen = [];
  const orig = console.error;
  console.error = (msg) => seen.push(String(msg));
  try {
    assert.deepEqual(loadConfig(dir), {
      ignoreRules: [],
      allowUnpinned: [],
    });
  } finally {
    console.error = orig;
  }
  assert.equal(seen.length, 1);
  assert.match(seen[0], /warning: could not parse .*signreach\.json/);
});

const prtRun = (runLines, extra = []) =>
  wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      ...extra,
      "jobs:",
      "  a:",
      "    steps:",
      ...runLines,
    ].join("\n"),
  );

test("SR001: shell gh pr checkout under pull_request_target", () => {
  const r = prtRun(["      - run: gh pr checkout 123"]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell gh pr checkout with expression argument", () => {
  const r = prtRun([
    "      - run: gh pr checkout ${{ github.event.pull_request.number }}",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell git fetch refs/pull/<n>/head", () => {
  const r = prtRun([
    "      - run: |",
    "          git fetch origin refs/pull/123/head",
    "          git checkout FETCH_HEAD",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell git fetch pull/<n>/merge refspec", () => {
  const r = prtRun(["      - run: git fetch origin pull/123/merge:pr"]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell git checkout refs/pull/<n>/merge expression", () => {
  const r = prtRun([
    "      - run: git checkout refs/pull/${{ github.event.pull_request.number }}/merge",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell git checkout head.sha expression", () => {
  const r = prtRun([
    "      - run: git checkout ${{ github.event.pull_request.head.sha }}",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell git checkout merge_commit_sha expression", () => {
  const r = prtRun([
    "      - run: git checkout ${{ github.event.pull_request.merge_commit_sha }}",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell git -C dir fetch PR ref, chained command", () => {
  const r = prtRun([
    "      - run: git -C repo fetch origin refs/pull/9/head && git -C repo checkout FETCH_HEAD",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell checkout inside bash -c and command substitution", () => {
  const a = prtRun(['      - run: bash -c "gh pr checkout 123; make"']);
  assert.ok(rules(a).includes("SR001"));
  const b = prtRun(["      - run: echo $(gh pr checkout 123)"]);
  assert.ok(rules(b).includes("SR001"));
});

test("no SR001: shell mentions in echo, comment and grep arguments", () => {
  const r = prtRun([
    "      - run: |",
    '          echo "gh pr checkout 123"',
    "          # gh pr checkout 123",
    '          grep -r "gh pr checkout" . || true',
    "          git checkout main # not refs/pull/123/head",
  ]);
  assert.ok(!rules(r).includes("SR001"));
});

test("no SR001: plain shell checkout and gh pr view", () => {
  const r = prtRun([
    "      - run: |",
    "          git fetch origin main",
    "          git checkout main",
    "          gh pr view 123",
  ]);
  assert.ok(!rules(r).includes("SR001"));
});

test("no SR001: shell PR checkout under a trusted trigger", () => {
  const r = wf(
    [
      "on: push",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    steps:",
      "      - run: gh pr checkout 123",
    ].join("\n"),
  );
  assert.ok(!rules(r).includes("SR001"));
});

test("SR001: checkout ref via workflow env indirection", () => {
  const r = prtRun(
    [
      "      - uses: actions/checkout@v4",
      "        with: {ref: '${{ env.R }}'}",
    ],
    ["env: {R: refs/pull/123/merge}"],
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout ref via job env indirection", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    env: {R: refs/pull/123/head}",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with: {ref: '${{ env.R }}'}",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout ref via step env indirection", () => {
  const r = prtRun([
    "      - uses: actions/checkout@v4",
    "        env: {R: refs/pull/123/head}",
    "        with: {ref: '${{ env.R }}'}",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("no SR001: job env override replaces dangerous workflow env ref", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "env: {R: refs/pull/123/head}",
      "jobs:",
      "  a:",
      "    env: {R: main}",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with: {ref: '${{ env.R }}'}",
    ].join("\n"),
  );
  assert.ok(!rules(r).includes("SR001"));
});

test("SR001: env value is a head.sha expression, ref uses env", () => {
  const r = prtRun(
    [
      "      - uses: actions/checkout@v4",
      "        with: {ref: '${{ env.R }}'}",
    ],
    ["env: {R: '${{ github.event.pull_request.head.sha }}'}"],
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: env number embedded in a refs/pull ref", () => {
  const r = prtRun(
    [
      "      - uses: actions/checkout@v4",
      "        with: {ref: 'refs/pull/${{ env.N }}/head'}",
    ],
    ["env: {N: 123}"],
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout repository via env indirection to head repo", () => {
  const r = prtRun(
    [
      "      - uses: actions/checkout@v4",
      "        with: {repository: '${{ env.REPO }}', ref: main}",
    ],
    ["env: {REPO: '${{ github.event.pull_request.head.repo.full_name }}'}"],
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell $R resolves from job env", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    env: {R: refs/pull/123/head}",
      "    steps:",
      "      - run: git fetch origin $R",
    ].join("\n"),
  );
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell ${R} resolves from step env", () => {
  const r = prtRun([
    "      - run: git checkout ${R}",
    "        env: {R: refs/pull/123/merge}",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: shell assignment then $R checkout in same script", () => {
  const r = prtRun([
    "      - run: |",
    "          R=refs/pull/123/merge",
    "          git checkout $R",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("known limit: matrix indirection for checkout ref not resolved", () => {
  const r = wf(
    [
      "on: pull_request_target",
      "permissions: {contents: read}",
      "jobs:",
      "  a:",
      "    strategy: {matrix: {r: [refs/pull/123/merge]}}",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with: {ref: '${{ matrix.r }}'}",
    ].join("\n"),
  );
  assert.ok(!rules(r).includes("SR001"));
});
test("SR001: line continuation in git fetch", () => {
  const r = prtRun([
    "      - run: |",
    "          git fetch origin \\",
    "          refs/pull/123/head",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: line continuation in gh pr checkout", () => {
  const r = prtRun([
    "      - run: |",
    "          gh pr \\",
    "          checkout 123",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: line continuation after git", () => {
  const r = prtRun([
    "      - run: |",
    "          git \\",
    "          checkout refs/pull/123/head",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: line continuation inside shell assignment value", () => {
  const r = prtRun([
    "      - run: |",
    "          R=refs/pull/123/\\",
    "          head",
    "          git checkout $R",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: line continuation inside double-quoted assignment", () => {
  const r = prtRun([
    "      - run: |",
    '          R="refs/pull/123/\\',
    '          head"',
    "          git checkout $R",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("no SR001: echo mention split by line continuation", () => {
  const r = prtRun([
    "      - run: |",
    '          echo "gh pr \\',
    '          checkout 123"',
    "          echo gh pr \\",
    "          checkout 123",
    "          git checkout main",
  ]);
  assert.ok(!rules(r).includes("SR001"));
});

test("no SR001: single-quoted continuation stays literal", () => {
  const r = prtRun([
    "      - run: |",
    "          R='refs/pull/123/\\",
    "          head'",
    "          git checkout $R",
  ]);
  assert.ok(!rules(r).includes("SR001"));
});

test("SR001: comment backslash does not hide the next line", () => {
  const r = prtRun([
    "      - run: |",
    "          git checkout main # note \\",
    "          gh pr checkout 123",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: escaped backslash is not a line continuation", () => {
  const r = prtRun([
    "      - run: |",
    "          echo foo\\\\",
    "          gh pr checkout 123",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: tabs, repeated spaces and quoted PR ref", () => {
  const a = prtRun([
    "      - run: |",
    "          git\tfetch\torigin\trefs/pull/123/head",
  ]);
  assert.ok(rules(a).includes("SR001"));
  const b = prtRun(['      - run: git    checkout    "refs/pull/123/head"']);
  assert.ok(rules(b).includes("SR001"));
  const c = prtRun(["      - run: git checkout 'refs/pull/123/head'"]);
  assert.ok(rules(c).includes("SR001"));
});

test("SR001: quoted, escaped and absolute-path command names", () => {
  for (const line of [
    "          'gh' pr checkout 123",
    '          "git" fetch origin refs/pull/123/head',
    "          g\\h pr checkout 123",
    "          /usr/bin/gh pr checkout 123",
    "          gh 'pr' 'checkout' 123",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
});

test("SR001: checkout after if, exec, sudo -u and redirection", () => {
  for (const line of [
    "          if gh pr checkout 123; then echo ok; fi",
    "          exec gh pr checkout 123",
    "          sudo -u runner gh pr checkout 123",
    "          >/tmp/log gh pr checkout 123",
    "          timeout 10 gh pr checkout 123",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
});

test("SR001: git and gh global flags before the subcommand", () => {
  const a = prtRun([
    "      - run: git --no-pager fetch origin refs/pull/123/head",
  ]);
  assert.ok(rules(a).includes("SR001"));
  const b = prtRun(["      - run: gh --repo o/r pr checkout 123"]);
  assert.ok(rules(b).includes("SR001"));
});

test("SR001: multi, concatenated, appended and declared assignments", () => {
  for (const lines of [
    ["          R=refs/pull/123/head S=x", "          git checkout $R"],
    ['          R=refs/pull/123/"head"', "          git checkout $R"],
    [
      "          R=refs/pull/123/",
      "          R+=head",
      "          git checkout $R",
    ],
    ["          declare R=refs/pull/123/head", "          git checkout $R"],
  ]) {
    const r = prtRun(["      - run: |", ...lines]);
    assert.ok(rules(r).includes("SR001"), lines.join(" / "));
  }
});

test("SR001: checkout via here-string and unquoted eval", () => {
  const a = prtRun(['      - run: bash <<< "gh pr checkout 123"']);
  assert.ok(rules(a).includes("SR001"));
  const b = prtRun(["      - run: eval gh pr checkout 123"]);
  assert.ok(rules(b).includes("SR001"));
});

test("SR001: checkout in a heredoc fed to bash", () => {
  const r = prtRun([
    "      - run: |",
    "          bash <<'EOF'",
    "          gh pr checkout 123",
    "          EOF",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("known limit: heredoc body scanned regardless of recipient", () => {
  // Declared in the README honest limits: heredoc bodies are scanned
  // as shell lines, so a heredoc that only prints a checkout command
  // still flags. Fail towards flagging, never towards SAFE.
  const r = prtRun([
    "      - run: |",
    "          cat <<'EOF'",
    "          gh pr checkout 123",
    "          EOF",
  ]);
  assert.ok(rules(r).includes("SR001"));
});

test("SR001: checkout in a case branch, one line and multi-line", () => {
  const a = prtRun([
    "      - run: case x in x) git checkout refs/pull/123/head;; esac",
  ]);
  assert.ok(rules(a).includes("SR001"));
  const b = prtRun([
    "      - run: |",
    "          case x in",
    "            x) git checkout refs/pull/123/head ;;",
    "          esac",
  ]);
  assert.ok(rules(b).includes("SR001"));
});

test("SR001: checkout in a one-line function definition, both forms", () => {
  const a = prtRun([
    "      - run: f() { git checkout refs/pull/123/head; }; f",
  ]);
  assert.ok(rules(a).includes("SR001"));
  const b = prtRun([
    "      - run: function f { git checkout refs/pull/123/head; }; f",
  ]);
  assert.ok(rules(b).includes("SR001"));
});

test("no SR001: echo mention inside case branch and function body", () => {
  const r = prtRun([
    "      - run: |",
    '          case x in x) echo "git checkout refs/pull/123/head";; esac',
    '          f() { echo "git checkout refs/pull/123/head"; }; f',
    "          git checkout main",
  ]);
  assert.ok(!rules(r).includes("SR001"));
});

test("SR001: case pattern variants and fallthrough terminators", () => {
  for (const line of [
    "          case x in x|y) git checkout refs/pull/123/head;; esac",
    '          case x in "x") git checkout refs/pull/123/head;; esac',
    "          case x in (x) git checkout refs/pull/123/head;; esac",
    "          case x in +(x|y)) git checkout refs/pull/123/head;; esac",
    "          case x in *.yml) gh pr checkout 123;; esac",
    "          case x in x) echo hi ;& y) git checkout refs/pull/123/head;; esac",
    "          case x in x) echo hi ;;& y) git checkout refs/pull/123/head;; esac",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
});

test("no SR001: PR ref as a case pattern with only an echo branch", () => {
  const r = prtRun([
    "      - run: case x in refs/pull/123/head) echo hi;; esac",
  ]);
  assert.ok(!rules(r).includes("SR001"));
});

test("SR001: function definition variants", () => {
  for (const line of [
    "          function f() { git checkout refs/pull/123/head; }; f",
    "          f () { git checkout refs/pull/123/head; }; f",
    "          f() ( git checkout refs/pull/123/head ); f",
    "          f() case x in x) git checkout refs/pull/123/head;; esac; f",
    "          f() { gh pr checkout 123; }; f",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
  const multi = prtRun([
    "      - run: |",
    "          f() {",
    "            git checkout refs/pull/123/head",
    "          }",
    "          f",
  ]);
  assert.ok(rules(multi).includes("SR001"));
});

test("SR001: coproc plain and named forms", () => {
  for (const line of [
    "          coproc git checkout refs/pull/123/head",
    "          coproc F { git checkout refs/pull/123/head; }",
    "          coproc F ( git checkout refs/pull/123/head )",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
});

test("SR001: background &, pipe |& and negation/time pipelines", () => {
  for (const line of [
    "          true & git checkout refs/pull/123/head",
    "          echo x |& git checkout refs/pull/123/head",
    "          time -p git checkout refs/pull/123/head",
    "          time ! git checkout refs/pull/123/head",
    "          ! time git checkout refs/pull/123/head",
    "          echo hi 2>&1 & git checkout refs/pull/123/head",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
});

test("SR001: literal for/select loop variable values resolve", () => {
  for (const line of [
    "          for x in refs/pull/123/head; do git checkout $x; done",
    "          select x in refs/pull/123/head; do git checkout $x; break; done",
    "          select x in a; do gh pr checkout 123; break; done",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
  const safe = prtRun([
    "      - run: for x in main dev; do git checkout $x; done",
  ]);
  assert.ok(!rules(safe).includes("SR001"));
});

test("SR001: brace expansion and process substitution", () => {
  for (const line of [
    "          git checkout refs/pull/123/{head,merge}",
    "          cat <(git checkout refs/pull/123/head)",
    "          source <(git checkout refs/pull/123/head)",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
  const safe = prtRun([
    '      - run: echo "<(git checkout refs/pull/123/head)"',
  ]);
  assert.ok(!rules(safe).includes("SR001"));
});

test("SR001: prefix wrappers with flag arguments", () => {
  for (const line of [
    "          nice -n 10 git checkout refs/pull/123/head",
    "          stdbuf -o L git checkout refs/pull/123/head",
    "          setsid git checkout refs/pull/123/head",
    "          ionice -c 2 git checkout refs/pull/123/head",
    "          taskset -c 0 git checkout refs/pull/123/head",
    "          taskset 0x1 git checkout refs/pull/123/head",
    "          chrt 10 git checkout refs/pull/123/head",
    "          xargs -a list.txt git checkout refs/pull/123/head",
    "          env --unset FOO git checkout refs/pull/123/head",
    "          sudo --user runner git checkout refs/pull/123/head",
    "          timeout --kill-after 5 10 git checkout refs/pull/123/head",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
});

test("SR001: script-argument wrappers flock/watch/trap/env -S/find", () => {
  for (const line of [
    "          flock /tmp/lock git checkout refs/pull/123/head",
    "          flock /tmp/lock -c 'git checkout refs/pull/123/head'",
    "          watch git checkout refs/pull/123/head",
    "          watch 'git checkout refs/pull/123/head'",
    "          trap 'git checkout refs/pull/123/head' EXIT",
    "          env -S 'git checkout refs/pull/123/head'",
    "          find . -exec git checkout refs/pull/123/head \\;",
    "          find . -execdir gh pr checkout 123 +",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
});

test("no SR001: echo mention inside script-argument wrappers", () => {
  const r = prtRun([
    "      - run: |",
    "          trap 'echo git checkout refs/pull/123/head' EXIT",
    "          watch 'echo git checkout refs/pull/123/head'",
    '          flock /tmp/lock echo "git checkout refs/pull/123/head"',
    "          find . -exec echo git checkout refs/pull/123/head \\;",
  ]);
  assert.ok(!rules(r).includes("SR001"));
});

test("SR001: other shells and attached bash -c script", () => {
  for (const line of [
    "          bash -c'git checkout refs/pull/123/head'",
    "          dash -c 'git checkout refs/pull/123/head'",
    '          pwsh -Command "git checkout refs/pull/123/head"',
    "          cmd /c git checkout refs/pull/123/head",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(rules(r).includes("SR001"), line);
  }
});

test("SR001: assignments behind structural prefixes resolve", () => {
  for (const lines of [
    ["          { R=refs/pull/123/head; git checkout $R; }"],
    ["          (R=refs/pull/123/head; git checkout $R)"],
    ["          if true; then R=refs/pull/123/head; git checkout $R; fi"],
    [
      "          case x in x) R=refs/pull/123/head;; esac",
      "          git checkout $R",
    ],
    ["          f() { R=refs/pull/123/head; git checkout $R; }; f"],
    ["          f() { local R=refs/pull/123/head; git checkout $R; }; f"],
  ]) {
    const r = prtRun(["      - run: |", ...lines]);
    assert.ok(rules(r).includes("SR001"), lines.join(" / "));
  }
});

test("known limits: array index, alias, interpreter and fed arguments", () => {
  // Declared by name in the README honest limits: these forms are not
  // followed, so they do not raise SR001 today. Pinning the behavior
  // keeps the declaration honest if the code changes.
  for (const line of [
    "          R=(refs/pull/123/head); git checkout ${R[0]}",
    "          alias co='git checkout refs/pull/123/head'; co",
    "          echo refs/pull/123/head | xargs git checkout",
    "          read R <<< refs/pull/123/head; git checkout $R",
  ]) {
    const r = prtRun(["      - run: |", line]);
    assert.ok(!rules(r).includes("SR001"), line);
  }
});
