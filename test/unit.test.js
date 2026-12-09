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
