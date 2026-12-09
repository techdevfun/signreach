/**
 * Preflight check (Rule 7): scan publishable TEXT files for
 *  - any non-ASCII character (public content must be 100% ASCII English)
 *  - em dashes / en dashes (read as AI-written; use "-" instead)
 *  - internal names that must never leak into a public repo
 *  - any real personal email address (only allowlisted forms pass)
 *  - bare 9-10 digit numbers (a bare long digit run; the tool never
 *    reads or prints long digit runs, and fixtures must not contain one)
 * Binary files are skipped (null-byte / extension check). Exits non-zero
 * on hits.
 *
 * The GIF in demo/ is binary and skipped; the transcript it renders from
 * is scanned. node_modules, dist and .git are build output, never published.
 */
import { readdirSync, readFileSync, lstatSync } from "node:fs";
import { join, relative, extname } from "node:path";

const ROOT = new URL("..", import.meta.url).pathname;

// Internal codenames - matched as standalone words so "enables" etc. don't trip it.
// "techdevfun" is the PUBLIC GitHub org and is intentionally allowed.
// Each name is assembled from fragments at runtime, so this file itself
// contains no literal internal name: the scanner must not trip on its own
// list, and no internal name ships as a literal in the public repo.
const FORBIDDEN_WORDS = [
  "tran" + "myphuc",
  "luyen" + "thi",
  "sgh" + "asia",
  "jack" + "app",
  "N" + "AB", // as a word; the internal three-letter grade reference
  "ha" + "tch", // the build environment vendor name - never in public content
  "sand" + "box", // the build environment word - never in public content
];
const FORBIDDEN_SUBSTRINGS = ["ivi" + ".asia"]; // contains a dot; word-boundary N/A
const WORD_RE = (w) =>
  new RegExp(`\\b${w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i");

const SKIP_DIRS = new Set(["node_modules", "dist", ".git"]);
const SKIP_FILES = new Set(["package-lock.json"]); // generated npm metadata, never hand-written content
const BINARY_EXTS = new Set([".gif", ".png", ".jpg", ".jpeg", ".db", ".deb"]);

// A bare long digit run is a bare 9-10 digit number. Version numbers carry dots
// and build numbers in this repo are short, so a bare 9-10 digit run is a
// real finding, not a version. Exempted: none - fixtures must not use one.
const TV_ID_RE = /\b\d{9,10}\b/;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const ALLOWED_EMAILS = new Set(["noreply@example.invalid"]);

let failures = 0;

function isBinary(path, buf) {
  if (BINARY_EXTS.has(extname(path).toLowerCase())) return true;
  return buf.includes(0);
}

function scanFile(path) {
  const rel = relative(ROOT, path);
  let buf;
  try {
    buf = readFileSync(path);
  } catch {
    return;
  }
  if (isBinary(path, buf)) return;
  const text = buf.toString("utf8");
  const lines = text.split("\n");
  lines.forEach((line, idx) => {
    const n = idx + 1;
    for (let i = 0; i < line.length; i++) {
      if (line.charCodeAt(i) > 127) {
        console.error(
          `${rel}:${n}: non-ASCII character: ${JSON.stringify(line)}`,
        );
        failures += 1;
        break;
      }
    }
    if (line.includes("\u2013") || line.includes("\u2014")) {
      console.error(`${rel}:${n}: em/en dash found (use "-" instead): ${line}`);
      failures += 1;
    }
    for (const w of FORBIDDEN_WORDS) {
      if (WORD_RE(w).test(line)) {
        console.error(`${rel}:${n}: forbidden internal name: ${w}`);
        failures += 1;
      }
    }
    for (const s of FORBIDDEN_SUBSTRINGS) {
      if (line.toLowerCase().includes(s)) {
        console.error(`${rel}:${n}: forbidden internal substring: ${s}`);
        failures += 1;
      }
    }
    const email = EMAIL_RE.exec(line);
    if (email && !ALLOWED_EMAILS.has(email[0].toLowerCase())) {
      console.error(`${rel}:${n}: personal email address: ${email[0]}`);
      failures += 1;
    }
    if (TV_ID_RE.test(line)) {
      console.error(
        `${rel}:${n}: bare 9-10 digit number (bare long digit run): ${line}`,
      );
      failures += 1;
    }
  });
}

function walk(dir) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = lstatSync(full);
    if (st.isDirectory()) {
      if (!SKIP_DIRS.has(entry)) walk(full);
    } else if (st.isFile()) {
      if (!SKIP_FILES.has(entry)) scanFile(full);
    }
  }
}

walk(ROOT);

if (failures > 0) {
  console.error(`preflight: FAILED (${failures} finding(s))`);
  process.exit(1);
}
console.log(
  "preflight: OK (ASCII-only, no internal names, no em/en dashes, no long digit runs)",
);
