import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFile } from "../src/scanner.js";

test("insecure fixture flags every rule (JS001-JS012)", () => {
  const findings = scanFile("tests/fixtures/insecure.ts");
  const ids = new Set(findings.map((f) => f.rule.id));
  for (const expected of [
    "JS001",
    "JS002",
    "JS003",
    "JS004",
    "JS005",
    "JS006",
    "JS007",
    "JS008",
    "JS009",
    "JS010",
    "JS011",
    "JS012",
  ]) {
    assert.ok(ids.has(expected), `missing ${expected}`);
  }
});

test("clean fixture produces zero findings", () => {
  const findings = scanFile("tests/fixtures/clean.ts");
  assert.deepEqual(
    findings,
    [],
    `expected no findings, got: ${findings.map((f) => f.rule.id).join(", ")}`,
  );
});
