import type { ScanResult } from "./analyze.js";

export function renderText(r: ScanResult): string {
  const lines: string[] = [];
  lines.push(`signreach verdict: ${r.verdict}`);
  lines.push(
    `workflows scanned: ${r.workflowsScanned}, findings: ${r.findings.length}, parse errors: ${r.parseErrors.length}`,
  );
  if (r.paths.length > 0) {
    lines.push("");
    lines.push("Exposure paths (secret NAMES only, never values):");
    for (const p of r.paths) lines.push(`  ${p.path}`);
  }
  if (r.findings.length > 0) {
    lines.push("");
    lines.push("Findings:");
    for (const f of r.findings) {
      lines.push(
        `  [${f.severity}] ${f.rule} ${f.workflow}${f.job ? ` job=${f.job}` : ""}: ${f.message}`,
      );
    }
  }
  for (const e of r.parseErrors) {
    lines.push(`  [parse-error] ${e.file}: ${e.error}`);
  }
  if (r.verdict === "UNKNOWN") {
    lines.push(
      "No workflow could be fully analyzed - treat this as unknown, not safe.",
    );
  }
  return lines.join("\n");
}

export function renderMarkdown(r: ScanResult): string {
  const lines: string[] = [];
  lines.push(`## signreach: ${r.verdict}`);
  lines.push("");
  lines.push(
    `Workflows scanned: ${r.workflowsScanned} - findings: ${r.findings.length} - parse errors: ${r.parseErrors.length}`,
  );
  if (r.paths.length > 0) {
    lines.push("");
    lines.push("### Exposure paths");
    lines.push("");
    lines.push("Secret names only, never values.");
    lines.push("");
    for (const p of r.paths) lines.push(`- \`${p.path}\``);
  }
  if (r.findings.length > 0) {
    lines.push("");
    lines.push("### Findings");
    lines.push("");
    lines.push("| Severity | Rule | Workflow | Job | Detail |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const f of r.findings) {
      const detail = f.message.replace(/\|/g, "\\|");
      lines.push(
        `| ${f.severity} | ${f.rule} | ${f.workflow} | ${f.job ?? "-"} | ${detail} |`,
      );
    }
  }
  for (const e of r.parseErrors) {
    lines.push("");
    lines.push(`Parse error in \`${e.file}\`: ${e.error}`);
  }
  if (r.verdict === "UNKNOWN") {
    lines.push("");
    lines.push(
      "No workflow could be fully analyzed - treat this as unknown, not safe.",
    );
  }
  return lines.join("\n");
}

export function renderJson(r: ScanResult): string {
  return JSON.stringify(r, null, 2);
}
