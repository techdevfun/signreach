/**
 * GitHub Action entry point. Reads inputs from INPUT_* environment
 * variables the way the Actions runner provides them, scans the
 * workspace, writes a Markdown step summary and verdict outputs,
 * and exits with the gate code. Zero dependencies, no network.
 */
import { appendFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { exitCodeOf, scanRoot } from "./analyze.js";
import { renderMarkdown, renderText } from "./report.js";
function input(name) {
    return (process.env[`INPUT_${name.replace(/-/g, "_").toUpperCase()}`] ?? "").trim();
}
export function runAction() {
    const path = input("path") || process.env["GITHUB_WORKSPACE"] || ".";
    const failOn = input("fail-on") || "at-risk";
    const result = scanRoot(resolve(path));
    console.log(renderText(result));
    const summaryFile = process.env["GITHUB_STEP_SUMMARY"];
    if (summaryFile) {
        appendFileSync(summaryFile, renderMarkdown(result) + "\n");
    }
    const outputFile = process.env["GITHUB_OUTPUT"];
    if (outputFile) {
        appendFileSync(outputFile, `verdict=${result.verdict}\n`);
        appendFileSync(outputFile, `findings=${result.findings.length}\n`);
    }
    return exitCodeOf(result.verdict, failOn);
}
function invokedAsScript() {
    const entry = process.argv[1];
    if (!entry)
        return false;
    try {
        return realpathSync(entry) === fileURLToPath(import.meta.url);
    }
    catch {
        return false;
    }
}
if (invokedAsScript()) {
    process.exitCode = runAction();
}
