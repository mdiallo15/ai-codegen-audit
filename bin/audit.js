#!/usr/bin/env node
// CLI entrypoint.
//
// Usage:
//   ai-codegen-audit [paths...] [--json]
//
// Exit codes:
//   0 — no findings
//   1 — high-severity findings present
//   2 — medium/low only
//   3 — bad CLI usage
import { scanTargets } from "../src/scanner.js";
import { reportText, reportJson } from "../src/reporter.js";

const args = process.argv.slice(2);
const json = args.includes("--json");
const targets = args.filter((a) => !a.startsWith("--"));

if (targets.length === 0) {
  console.error(
    "ai-codegen-audit — usage: ai-codegen-audit <path> [<path>...] [--json]",
  );
  process.exit(3);
}

const findings = scanTargets(targets);
process.stdout.write(json ? reportJson(findings) + "\n" : reportText(findings));

if (findings.some((f) => f.rule.severity === "high")) process.exit(1);
if (findings.length > 0) process.exit(2);
process.exit(0);
