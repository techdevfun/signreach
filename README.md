# signreach

Where is your release-signing path exposed? signreach is a GitHub Action
and CLI that maps trigger -> workflow/job -> permissions -> secret names
-> third-party actions -> signing steps, and gates CI on the result.

![signreach demo](demo/signreach-demo.gif)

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
| SR001 | critical | Untrusted trigger + checkout of PR code (head/merge ref, actions/checkout or shell in `run:`) |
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

## Why

On 2026-12-05 HashiCorp identified malicious activity in its CI
systems. Bulletin HCSEC-2026-64 (published 2026-12-07, updated
2026-12-08) said it had not identified evidence that published
releases or the Signore1 signing key were compromised, with the
investigation still ongoing. Researchers at Aikido reported a sharper
picture: two bot accounts pushed secret-stealing workflows into 12
repositories, with credentials leaving CI in at least six. The
accounts differ and this tool does not settle them (facts checked
2026-12-09; `signreach explain incident` has the sourced summary).

Either way, a signed release only helps if the signing path is clean.
signreach answers, offline and with secret NAMES only, which triggers
can reach which signing secrets, through which jobs, next to which
unpinned third-party actions and excess write permissions.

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
- Checkout detection (SR001) covers `actions/checkout` `ref:` and
  `repository:` inputs (PR head, the merge commit,
  `refs/pull/<n>/head|merge` literal or expression-built, and the PR
  head repository) and shell checkouts in `run:` steps: `gh pr
  checkout`, and `git fetch` / `checkout` / `switch` / `pull` /
  `merge` / `reset` / `cherry-pick` naming a PR head or merge ref
  (including `pull/<n>/head` refspecs and brace expansion such as
  `refs/pull/<n>/{head,merge}`), `head.sha` or `merge_commit_sha`.
- Shell detection is pattern matching over the constructs listed
  below. It is NOT a full bash parser and does not claim to cover
  all of shell: a construct outside this list can evade SR001, so
  SAFE means "no listed pattern found", not proof that no checkout
  of PR code exists. Backslash-newline line continuations are joined
  quote-aware before scanning (including a continuation inside an
  assignment value), and tabs, repeated spaces, quoted refs and
  quoted, escaped or absolute-path command names are normalized.
  Only commands in command position count; mentions in
  `echo`/`printf` output, comments, or another tool's arguments do
  not. Command position is recognized after: the start of the
  script, a newline, `;`, `&&`, `||`, `|`, `|&`, a background `&`,
  a `case` branch pattern `)` (alternation, quoted and extglob
  patterns, and the `;&` / `;;&` fallthroughs), a function
  definition body (`f() { ...; }`, `function f { ...; }`,
  `function f() { ...; }`, subshell and `case` bodies), `coproc`
  (plain and named), `{ ...; }` and `( ... )` groups,
  `if`/`elif`/`else`/`then`, `while`/`until`/`do`, `for`/`select`
  loops, `!` negation, `time`, leading redirections, leading
  `NAME=value` assignments, and the prefix wrappers `sudo`, `env`,
  `command`, `exec`, `xargs`, `timeout`, `nice`, `nohup`, `stdbuf`,
  `setsid`, `ionice`, `taskset` and `chrt`. Nested scripts are
  followed for `bash`/`sh`/`zsh`/`dash`/`ksh`/`ash` `-c` and
  here-strings, `eval`, `flock` (lock file plus command, and
  `flock -c`), `watch`, `trap` handlers, `env -S`, `find -exec` /
  `-execdir`, `pwsh`/`powershell -Command`, `cmd /c`, command
  substitution `$(...)` and backticks, and process substitution
  `<(...)` / `>(...)`. Heredoc bodies are scanned as shell lines
  regardless of the receiving command, so a heredoc that only
  prints a checkout command can false-positive; a checkout fed to
  a shell that way is caught. Dead code is not evaluated either: a
  checkout inside an uncalled function or an unreachable
  `case`/`if` branch still flags. Both fail towards flagging,
  never towards SAFE.
- Literal `env:` values at workflow, job and step level are
  resolved into checkout refs and shell commands (`${{ env.X }}`,
  `$X`, `${X}`), including simple literal shell assignments earlier
  in the same `run:` script (also behind `{`, `(`, `then`, `case`
  pattern and function-definition prefixes) and literal
  `for`/`select` loop values, with step over job over workflow
  override order. Workflow-level `env:` secrets are inherited per
  variable: a job that overrides the same variable no longer
  inherits that secret.
- SR001 does not follow, by name: `matrix:` or reusable-workflow
  `inputs:` indirection; env values written at runtime
  (`$GITHUB_ENV`, command substitution, files); checkout logic in
  scripts, Makefiles, composite actions or reusable workflows the
  workflow invokes; other tools such as `hub`, `git clone` of a
  fork, `docker run`, `kubectl exec`, `ssh`, GNU `parallel`, or
  `awk` `system()`; interpreters other than the shells above
  (`python -c`, `perl -e`, `ruby -e`, `node -e` and friends); a
  command name built from a variable, alias definition, git alias
  or `${IFS}` expansion; a checkout command or argument
  constructed at runtime (printed or decoded and piped into a
  shell, arguments fed to `xargs` or `find -exec {}` from stdin or
  files); variables set by `read`/`mapfile`; array assignments and
  indexing (`${R[0]}`, `${R[@]}`); parameter expansion beyond `$X`
  and `${X}` (defaults, substring and pattern forms such as
  `${R:-...}` when the ref itself is not written literally); and
  handler strings for `bind`, `complete`, `at`, `batch` or
  `crontab`.

## Roadmap

- SARIF output for code scanning.
- Composite-action and local reusable-workflow traversal.
- Anchor/alias support in the YAML subset parser.
- npm publish and a Marketplace listing after field feedback.

## License

MIT. Not affiliated with HashiCorp. Incident facts above are summarized
from bulletin HCSEC-2026-64 and Aikido's public report, checked
2026-12-09; see `signreach explain incident` for the sourced version.
