# signreach

Where is your release-signing path exposed? signreach is a GitHub Action
and CLI that maps trigger -> workflow/job -> permissions -> secret names
-> third-party actions -> signing steps, and gates CI on the result.

![signreach demo](demo/signreach-demo.gif)

## Why

On 2026-12-05 HashiCorp identified malicious activity in its CI systems.
Bulletin HCSEC-2026-64 (published 2026-12-07, updated 2026-12-08) says
HashiCorp had not identified evidence that published releases were
compromised, and that its investigation into the Signore1 signing key
found no evidence the key was compromised or exfiltrated; the overall
investigation was still ongoing. Researchers at Aikido reported a
sharper picture: two bot accounts pushed secret-stealing workflows into
12 repositories, with credentials leaving CI in at least six of them.
Those accounts differ, and this tool does not settle them (facts checked
2026-12-09; run `signreach explain incident` for the sourced summary).

The lesson that does not depend on the outcome: a signed release only
helps if the signing path is clean. Most teams cannot answer, for their
own repository, which triggers can reach which signing or distribution
secrets, through which jobs, next to which unpinned third-party actions,
with how much excess write permission. signreach answers that one
question, offline, with secret NAMES only - never values.

## Use it as a GitHub Action

```yaml
name: signreach
on: [pull_request, push]
permissions:
  contents: read
jobs:
  signreach:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: techdevfun/signreach@v0
        with:
          fail-on: at-risk # or: exposed
```

The action writes a Markdown exposure-path report to the job step
summary, sets `verdict` and `findings` outputs, and fails the job when
the gate trips. It needs no token and makes no network calls.

## Use the CLI from source

Not on npm yet - install from source:

```bash
git clone https://github.com/techdevfun/signreach.git
cd signreach
npm ci && npm run build
node dist/cli.js scan /path/to/your/repo
node dist/cli.js check /path/to/your/repo
node dist/cli.js init /path/to/your/repo
node dist/cli.js explain incident
```

`scan` prints exposure paths and findings; `--json` and
`--format markdown` give machine and step-summary output. `check` is
the one-line CI gate. `init` scaffolds `signreach.json` plus a starter
workflow. Exit codes: SAFE 0, EXPOSED/AT-RISK 1, UNKNOWN 2
(`--fail-on exposed` lets AT-RISK pass).

Example path from the bundled exposed fixture:

```text
pull_request_target -> .github/workflows/release.yml/sign ->
perms[write-all] -> secrets[COSIGN_PRIVATE_KEY, RELEASE_SIGNING_KEY] ->
third-party[some-vendor/sign-action@v2] -> signing[sign the artifact]
```

## Rules

| Rule | Severity | What it catches |
| --- | --- | --- |
| SR001 | critical | Untrusted trigger + checkout of PR code (head/merge ref) |
| SR002 | critical | Untrusted trigger + secrets referenced in the job |
| SR003 | high | Excess write permissions next to secrets/signing |
| SR004 | high | Third-party action not pinned to a full SHA next to secrets/signing |
| SR005 | critical | Signing step sharing a job with an unpinned action or curl-pipe-to-shell |
| SR006 | medium | No permissions block (repository default applies) |
| SR007 | high | `secrets: inherit` on a reusable workflow call |
| SR008 | high | curl/wget piped to a shell next to secrets |

Verdicts: EXPOSED (a critical path exists), AT-RISK (high/medium
findings), SAFE (workflows parsed, no findings), UNKNOWN (no workflow
found or none could be parsed - fail closed, never SAFE).

Configuration in `signreach.json`: `ignoreRules` (rule ids to skip) and
`allowUnpinned` (action prefixes you accept unpinned).

## Where rivals beat us

Checked 2026-12-09. signreach is a narrow path mapper, not a general
scanner, and the established tools are stronger almost everywhere else:

- **zizmor** (free, MIT, Rust) is the deep GitHub Actions static
  analyzer: dozens of audits (template injection, dangerous triggers,
  cache poisoning, credential persistence, impostor commits), SARIF
  output and auto-fix for many findings. If you run one workflow
  scanner, run zizmor. signreach does not do template-injection or
  cache analysis at all.
- **OpenSSF Scorecard** (free, CLI + Action) scores whole-repository
  posture across 18-19 checks (branch protection, pinned dependencies,
  token permissions, signed releases) with a public dataset. It answers
  "is this project well run"; it does not draw the path from a trigger
  to your signing secret.
- **actionlint** catches workflow syntax and expression mistakes before
  they run; signreach assumes the YAML is valid and asks who can reach
  the keys.
- **StepSecurity** watches runners at runtime (egress, tampering) as a
  platform; signreach is static and offline, so it cannot see what a
  job actually did.
- **poutine** scans CI/CD supply-chain patterns across several
  platforms; signreach is GitHub-only today.

The wedge is only this: one question, answered as a path you can paste
into a review, gated in CI, zero dependencies, no token, no network.
Run it next to zizmor, not instead of it.

## Honest limits

- The YAML parser is a zero-dependency subset (maps, lists, flow style,
  block scalars, comments). Anchors, aliases and merge keys are not
  supported; a workflow using them reports a parse error and the
  verdict fails closed to UNKNOWN instead of guessing.
- Static analysis cannot see branch protection, environment protection
  rules, required reviewers, or `if:` guards that may make an untrusted
  trigger safe in practice. Findings are paths to review, not proof of
  compromise.
- Only `.github/workflows/*.yml|yaml` in the scanned root is read.
  Reusable workflows in other repositories are seen only at the call
  site (`secrets: inherit` is flagged; their internals are not fetched).
- Secret names are printed by design; values are never read. If your
  secret names themselves are sensitive, treat the report as internal.
- Signing detection is name/pattern based (cosign, gpg, sigstore,
  attest, provenance and friends). A custom signing script with an
  unusual name can be missed; the secret-reachability rules still apply.
- Secret detection covers `secrets.NAME`, `secrets['NAME']` and
  `secrets["NAME"]`, workflow-level `env:` inherited by jobs, and
  whole-context forms such as `toJSON(secrets)` (reported as
  `all-secrets`). Secret references hidden inside composite actions or
  reusable workflows in other repositories are not seen, because those
  internals are not fetched (see above).
- Checkout detection (SR001) reads the `ref:` and `repository:` inputs
  of `actions/checkout` steps. It covers the PR head (`head.sha`,
  `head.ref`, `github.head_ref`, `workflow_run` head), the PR merge
  commit (`refs/pull/<n>/merge`, `merge_commit_sha`), the
  `refs/pull/<n>/head` form (literal or expression-built), and
  checking out the PR head repository. It does not follow indirection
  through `env:`, `matrix:`, or reusable-workflow `inputs:`, and it
  does not analyze shell checkouts inside `run:` steps (for example
  `git fetch` / `git checkout` of a PR ref, or `gh pr checkout`).
  Workflow-level `env:` secrets are inherited per variable: a job that
  overrides the same variable no longer inherits that secret.

## Roadmap

- SARIF output for code scanning.
- Composite-action and local reusable-workflow traversal.
- Anchor/alias support in the YAML subset parser.
- npm publish and a Marketplace listing after field feedback.

## License

MIT. Not affiliated with HashiCorp. Incident facts above are summarized
from bulletin HCSEC-2026-64 and Aikido's public report, checked
2026-12-09; see `signreach explain incident` for the sourced version.
