const RESET = "\x1b[0m";
const BOLD = "\x1b[1m";
const DIM = "\x1b[2m";
const RED = "\x1b[31m";
const YELLOW = "\x1b[33m";
const BLUE = "\x1b[34m";

function color(severity) {
  if (severity === "high") return RED;
  if (severity === "medium") return YELLOW;
  return BLUE;
}

export function reportText(findings) {
  if (findings.length === 0) {
    return `${BOLD}✓ No findings.${RESET}\n`;
  }

  const out = [];
  out.push(`${BOLD}${findings.length} finding(s):${RESET}\n`);

  for (const f of findings) {
    const sev = f.rule.severity.toUpperCase().padEnd(6);
    out.push(
      `${color(f.rule.severity)}${sev}${RESET} ` +
        `${BOLD}${f.rule.id}${RESET} ${f.rule.title}`,
    );
    out.push(`  ${DIM}${f.file}:${f.line}:${f.column}${RESET}`);
    out.push(`  ${DIM}${f.rule.cwe} · ${f.rule.owasp}${RESET}`);
    out.push(`  > ${f.excerpt}`);
    out.push(`  ${DIM}why:${RESET} ${f.rule.rationale}`);
    out.push(`  ${DIM}fix:${RESET} ${f.rule.remediation}`);
    out.push("");
  }

  const high = findings.filter((f) => f.rule.severity === "high").length;
  const med = findings.filter((f) => f.rule.severity === "medium").length;
  const low = findings.filter((f) => f.rule.severity === "low").length;
  out.push(
    `${BOLD}Summary:${RESET} ` +
      `${RED}${high} high${RESET}, ${YELLOW}${med} medium${RESET}, ` +
      `${BLUE}${low} low${RESET}`,
  );
  return out.join("\n") + "\n";
}

export function reportJson(findings) {
  return JSON.stringify(
    {
      schema: "ai-codegen-audit/v1",
      generatedAt: new Date().toISOString(),
      findings: findings.map((f) => ({
        file: f.file,
        line: f.line,
        column: f.column,
        ruleId: f.rule.id,
        title: f.rule.title,
        severity: f.rule.severity,
        cwe: f.rule.cwe,
        owasp: f.rule.owasp,
        rationale: f.rule.rationale,
        remediation: f.rule.remediation,
        excerpt: f.excerpt,
      })),
    },
    null,
    2,
  );
}
