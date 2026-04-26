import { readFileSync, statSync, readdirSync } from "node:fs";
import { join, extname, relative } from "node:path";
import { RULES, lowBcryptCost } from "./rules.js";

const EXTS = new Set([".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"]);
const SKIP_DIRS = new Set([
  "node_modules",
  ".next",
  ".git",
  "dist",
  "build",
  "out",
  "coverage",
]);

export function listFiles(target) {
  const out = [];
  const stat = statSync(target);
  if (stat.isFile()) {
    if (EXTS.has(extname(target))) out.push(target);
    return out;
  }
  walk(target, out);
  return out;
}

function walk(dir, acc) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name) || entry.name.startsWith(".")) continue;
      walk(join(dir, entry.name), acc);
    } else if (entry.isFile() && EXTS.has(extname(entry.name))) {
      acc.push(join(dir, entry.name));
    }
  }
}

export function scanFile(filepath, cwd = process.cwd()) {
  const findings = [];
  const text = readFileSync(filepath, "utf8");
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    // Skip pure comment lines so we don't flag rule docs in the scanner itself.
    if (/^\s*(\/\/|\*|#)/.test(line)) continue;

    for (const rule of RULES) {
      const m = rule.pattern.exec(line);
      if (!m) continue;
      if (rule.unless && rule.unless.test(line)) continue;
      if (rule.id === "JS012" && !lowBcryptCost(line)) continue;
      findings.push({
        file: relative(cwd, filepath),
        line: i + 1,
        column: (m.index ?? 0) + 1,
        rule,
        excerpt: line.trim().slice(0, 200),
      });
    }
  }
  return findings;
}

export function scanTargets(targets) {
  const all = [];
  for (const t of targets) {
    for (const file of listFiles(t)) all.push(...scanFile(file));
  }
  return all;
}
