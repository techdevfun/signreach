#!/usr/bin/env bash
# Capture the demo transcript from the REAL CLI (no hand-edited output).
# Runs in a scratch dir with relative paths so no absolute builder paths
# leak into the transcript. Fixtures are the bundled examples.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRATCH=/tmp/signreach-demo
BIN="$SCRATCH/bin"
rm -rf "$SCRATCH"
mkdir -p "$BIN" "$ROOT/demo"
ln -sf "$ROOT/dist/cli.js" "$BIN/signreach"
chmod +x "$ROOT/dist/cli.js"
cp -r "$ROOT/examples/exposed-repo" "$SCRATCH/exposed-repo"
cp -r "$ROOT/examples/safe-repo" "$SCRATCH/safe-repo"
export PATH="$BIN:$PATH"
OUT="$ROOT/demo/transcript.txt"
cd "$SCRATCH"
{
  echo "# signreach demo - real CLI output"
  echo "# (scan exposed -> check gate -> scan safe -> explain rules)"
  echo ""
  echo "$ signreach scan exposed-repo"
  signreach scan exposed-repo || echo "exit: $?"
  echo ""
  echo "$ signreach check exposed-repo"
  signreach check exposed-repo || echo "exit: $?"
  echo ""
  echo "$ signreach scan safe-repo"
  signreach scan safe-repo
  echo ""
  echo "$ signreach explain rules"
  signreach explain rules
} > "$OUT" 2>&1
echo "transcript written: $OUT ($(wc -l < "$OUT") lines)"
