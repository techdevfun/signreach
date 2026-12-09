#!/usr/bin/env python3
"""Build the staging manifest: every file to push, with sha256.

Excludes node_modules and .git. dist IS published: action.yml runs dist/action.js directly. Marks the demo
GIF as binary. Prints the file count and total bytes.
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(
    os.path.dirname(ROOT),
    "signreach-manifest-2026-12-09.json",
)
SKIP_DIRS = {"node_modules", ".git"}
BINARY_EXTS = {".gif", ".png", ".jpg", ".jpeg", ".db", ".deb"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


entries = []
total = 0
for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
    for name in sorted(filenames):
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, ROOT)
        entries.append(
            {
                "local_file": full,
                "mode": "100755" if rel.replace(os.sep, "/") in ("dist/cli.js", "scripts/capture-demo.sh") else "100644",
                "path": rel.replace(os.sep, "/"),
                "sha256": sha256(full),
                "binary": os.path.splitext(name)[1].lower() in BINARY_EXTS,
            }
        )
        total += os.path.getsize(full)

entries.sort(key=lambda e: e["path"])
with open(OUT, "w") as f:
    json.dump({"entries": entries}, f, indent=2)
    f.write("\n")
print(f"manifest: {len(entries)} entries, {total} bytes -> {OUT}")
for e in entries:
    print(f"  {e['path']}")
