#!/usr/bin/env node
import { existsSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, resolve } from "node:path";
import { exitCodeOf, scanRoot } from "./analyze.js";
import { EXPLAIN_TOPICS, explain } from "./explain.js";
import { renderJson, renderMarkdown, renderText } from "./report.js";
import { VERSION } from "./version.js";
const HELP = `signreach ${VERSION} - where is your release-signing path exposed?

Usage:
  signreach scan [path] [--json] [--format text|markdown|json] [--fail-on at-risk|exposed]
  signreach check [path] [--fail-on at-risk|exposed]
  signreach init [path]
  signreach explain [${EXPLAIN_TOPICS.join("|")}]

scan prints exposure paths: trigger -> workflow/job -> permissions ->
secret NAMES (never values) -> third-party actions -> signing steps.
check is the one-line CI gate. Exit codes: SAFE 0, EXPOSED/AT-RISK 1,
UNKNOWN 2.`;
function parseOptions(args) {
    const opts = { path: ".", format: "text", failOn: "at-risk" };
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--json")
            opts.format = "json";
        else if (a === "--format")
            opts.format = args[++i] ?? "text";
        else if (a.startsWith("--format="))
            opts.format = a.slice(9);
        else if (a === "--fail-on")
            opts.failOn = args[++i] ?? "at-risk";
        else if (a.startsWith("--fail-on="))
            opts.failOn = a.slice(10);
        else if (!a.startsWith("--"))
            opts.path = a;
    }
    return opts;
}
function init(root) {
    const configPath = join(root, "signreach.json");
    const wfDir = join(root, ".github", "workflows");
    const wfPath = join(wfDir, "signreach.yml");
    if (!existsSync(configPath)) {
        writeFileSync(configPath, JSON.stringify({ ignoreRules: [], allowUnpinned: [] }, null, 2) + "\n");
        console.log(`wrote ${configPath}`);
    }
    else {
        console.log(`kept existing ${configPath}`);
    }
    mkdirSync(wfDir, { recursive: true });
    if (!existsSync(wfPath)) {
        writeFileSync(wfPath, [
            "name: signreach",
            "on:",
            "  pull_request:",
            "  push:",
            "    branches: [main]",
            "permissions:",
            "  contents: read",
            "jobs:",
            "  signreach:",
            "    runs-on: ubuntu-latest",
            "    steps:",
            "      - uses: actions/checkout@v4",
            "      - uses: techdevfun/signreach@v0",
            "        with:",
            "          fail-on: at-risk",
            "",
        ].join("\n"));
        console.log(`wrote ${wfPath}`);
    }
    else {
        console.log(`kept existing ${wfPath}`);
    }
    return 0;
}
export function main(argv) {
    const [command, ...rest] = argv;
    if (!command || command === "--help" || command === "-h") {
        console.log(HELP);
        return command ? 0 : 2;
    }
    if (command === "--version" || command === "-v") {
        console.log(VERSION);
        return 0;
    }
    if (command === "explain") {
        const topic = rest[0] ?? "incident";
        const text = explain(topic);
        if (!text) {
            console.error(`unknown topic "${topic}" - try: ${EXPLAIN_TOPICS.join(", ")}`);
            return 2;
        }
        console.log(text);
        return 0;
    }
    if (command === "init") {
        return init(resolve(parseOptions(rest).path));
    }
    if (command === "scan" || command === "check") {
        const opts = parseOptions(rest);
        const result = scanRoot(resolve(opts.path));
        if (command === "check") {
            console.log(`signreach check: ${result.verdict} (${result.findings.length} finding(s), ${result.workflowsScanned} workflow(s))`);
        }
        else if (opts.format === "json") {
            console.log(renderJson(result));
        }
        else if (opts.format === "markdown") {
            console.log(renderMarkdown(result));
        }
        else {
            console.log(renderText(result));
        }
        return exitCodeOf(result.verdict, opts.failOn);
    }
    console.error(`unknown command "${command}"\n\n${HELP}`);
    return 2;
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
    process.exitCode = main(process.argv.slice(2));
}
