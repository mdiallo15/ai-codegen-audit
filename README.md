# ai-codegen-audit

Static scanner that catches the security footguns LLM code generators (Copilot,
Cursor, Claude, Codeium, etc.) routinely emit. Zero dependencies, zero config —
runs in plain Node 22+ with native TypeScript stripping.

> Built by [Marwan Diallo](https://marwandiallo.com) — security architect at
> Microsoft, founder of Diallo Group. The motivation: every audit I've done in
> the last six months has surfaced the same recycled patterns.

## Quickstart

```bash
npx @mdiallo15/ai-codegen-audit src/

# JSON output for CI
npx @mdiallo15/ai-codegen-audit src/ --json > findings.json
```

Exit codes: `0` clean, `1` high-severity findings, `2` medium/low only, `3` bad
usage. Drop into a GitHub Action and `if: failure()` your high-severity gate.

## Rules (v0.1)

| ID    | Severity | CWE     | OWASP                      | Catches                                      |
| ----- | -------- | ------- | -------------------------- | -------------------------------------------- |
| JS001 | high     | CWE-95  | A03 Injection              | `eval()`                                     |
| JS002 | high     | CWE-95  | A03 Injection              | `new Function()`                             |
| JS003 | high     | CWE-79  | A03 Injection              | `innerHTML=`, `outerHTML=`, `document.write` |
| JS004 | medium   | CWE-79  | A03 Injection              | `dangerouslySetInnerHTML`                    |
| JS005 | high     | CWE-78  | A03 Injection              | `exec`/`execSync` w/ template interpolation  |
| JS006 | medium   | CWE-338 | A02 Cryptographic Failures | `Math.random()` near security keywords       |
| JS007 | high     | CWE-327 | A02 Cryptographic Failures | Deprecated `crypto.createCipher`             |
| JS008 | high     | CWE-345 | A02 Cryptographic Failures | `jwt.sign/verify` without algorithm pinned   |
| JS009 | high     | CWE-89  | A03 Injection              | SQL string interpolation in `query/execute`  |
| JS010 | high     | CWE-798 | A07 Auth Failures          | Hardcoded API keys / secrets                 |
| JS011 | high     | CWE-295 | A02 Cryptographic Failures | `rejectUnauthorized: false`                  |
| JS012 | medium   | CWE-916 | A02 Cryptographic Failures | `bcrypt.hash` with cost < 10                 |

## Why regex, not AST?

The LLM patterns are line-local and stylistically uniform — regex catches
them with near-zero false negatives, runs in milliseconds on a monorepo,
and is trivial to review. Pair this with a real flow-sensitive SAST
(Semgrep, CodeQL) for taint analysis and inter-procedural reasoning.

## Tests

```bash
npm test
```

Runs against two fixtures: `tests/fixtures/insecure.ts` (must hit every
rule) and `tests/fixtures/clean.ts` (must produce zero findings).

## Suppressing false positives

Two directives:

```ts
// audit-ignore-file
// (place anywhere in the first 5 lines — skips the whole file)

const html = userInput; // audit-ignore JS003 — sanitized upstream
const html = userInput; // audit-ignore   (suppresses every rule on this line)
```

Use sparingly. Document the reason in the comment.

## Roadmap

- [ ] Python rules (Django/Flask SQLi, `pickle.load`, `subprocess.shell=True`)
- [ ] CI action wrapper (`mdiallo15/ai-codegen-audit-action`)
- [ ] SARIF output for GitHub code scanning
- [ ] Per-rule suppression comments (`// audit-ignore JS003: reason`)

## License

MIT — see [LICENSE](./LICENSE).
