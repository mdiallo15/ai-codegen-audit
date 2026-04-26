// audit-ignore-file — this file declares pattern strings for security rules,
// which would otherwise self-flag.
//
// Rule definitions.
//
// Every rule maps to a CWE and an OWASP Top 10 (2021) category. Rules are
// regex-based on purpose: fast, dependency-free, easy to review, and catch
// the obvious classes of footguns that LLM code generators emit. Pair with
// a real SAST (Semgrep, CodeQL) for flow-sensitive analysis.

/**
 * @typedef {"high" | "medium" | "low"} Severity
 * @typedef {Object} Rule
 * @property {string} id
 * @property {string} title
 * @property {Severity} severity
 * @property {string} cwe
 * @property {string} owasp
 * @property {RegExp} pattern
 * @property {RegExp} [unless]
 * @property {string} rationale
 * @property {string} remediation
 */

/** @type {Rule[]} */
export const RULES = [
  {
    id: "JS001",
    title: "Use of eval()",
    severity: "high",
    cwe: "CWE-95",
    owasp: "A03 Injection",
    pattern: /\beval\s*\(/,
    rationale:
      "eval executes arbitrary strings as code; one tainted input is full RCE.",
    remediation:
      "Replace with JSON.parse, a parser library, or an explicit dispatch table.",
  },
  {
    id: "JS002",
    title: "new Function() constructor",
    severity: "high",
    cwe: "CWE-95",
    owasp: "A03 Injection",
    pattern: /new\s+Function\s*\(/,
    rationale: "Equivalent to eval — turns strings into executable code.",
    remediation: "Use a static lookup or a sandboxed parser.",
  },
  {
    id: "JS003",
    title: "innerHTML / outerHTML / document.write assignment",
    severity: "high",
    cwe: "CWE-79",
    owasp: "A03 Injection",
    pattern: /\.(inner|outer)HTML\s*=|document\.write\s*\(/,
    rationale:
      "Concatenating user input into DOM HTML is the classic XSS sink.",
    remediation:
      "Use textContent, DOM APIs, or a sanitizer (DOMPurify). In React, never bypass JSX.",
  },
  {
    id: "JS004",
    title: "dangerouslySetInnerHTML",
    severity: "medium",
    cwe: "CWE-79",
    owasp: "A03 Injection",
    pattern: /dangerouslySetInnerHTML/,
    rationale:
      "Bypasses React's escaping. Safe only if the HTML was just sanitized.",
    remediation:
      "Sanitize with DOMPurify before injection or render text instead.",
  },
  {
    id: "JS005",
    title: "child_process exec/execSync with interpolation",
    severity: "high",
    cwe: "CWE-78",
    owasp: "A03 Injection",
    pattern: /\b(exec|execSync)\s*\(\s*[`"'][^`"']*\$\{/,
    rationale: "Shell-string interpolation enables command injection.",
    remediation:
      "Use execFile/spawn with an args array — never pass user input through a shell.",
  },
  {
    id: "JS006",
    title: "Math.random() used in security context",
    severity: "medium",
    cwe: "CWE-338",
    owasp: "A02 Cryptographic Failures",
    // Match if Math.random() appears on the same line as any security keyword,
    // in either order.
    pattern:
      /(?=.*\bMath\.random\s*\(\s*\))(?=.*(token|secret|password|otp|nonce|csrf|session|key))/i,
    rationale:
      "Math.random is a non-cryptographic PRNG; tokens become predictable.",
    remediation:
      "Use crypto.randomBytes / crypto.randomUUID / globalThis.crypto.getRandomValues.",
  },
  {
    id: "JS007",
    title: "crypto.createCipher (deprecated, no IV)",
    severity: "high",
    cwe: "CWE-327",
    owasp: "A02 Cryptographic Failures",
    pattern: /crypto\.createCipher\s*\(/,
    rationale: "Deprecated since Node 10. Derives keys via MD5 and lacks IVs.",
    remediation:
      "Use crypto.createCipheriv with AES-GCM and a fresh random IV.",
  },
  {
    id: "JS008",
    title: "JWT sign/verify without algorithm pinned",
    severity: "high",
    cwe: "CWE-345",
    owasp: "A02 Cryptographic Failures",
    pattern: /jwt\.(sign|verify)\s*\([^)]*\)/,
    unless: /algorithms?\s*:/,
    rationale:
      "Without an explicit algorithm, attackers can flip to 'none' or alg-confusion.",
    remediation:
      "Always pass { algorithm: 'HS256' } on sign and { algorithms: ['HS256'] } on verify.",
  },
  {
    id: "JS009",
    title: "SQL string concatenation / template",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03 Injection",
    pattern:
      /\b(query|execute|raw)\s*\(\s*[`"'][^`"']*(SELECT|INSERT|UPDATE|DELETE)[^`"']*\$\{/i,
    rationale:
      "Interpolating values into SQL strings is the textbook injection sink.",
    remediation:
      "Use parameterized queries / prepared statements / ORM bindings.",
  },
  {
    id: "JS010",
    title: "Hardcoded secret",
    severity: "high",
    cwe: "CWE-798",
    owasp: "A07 Identification & Authentication Failures",
    pattern:
      /(api[_-]?key|secret|password|token|private[_-]?key)\s*[:=]\s*[`"'][A-Za-z0-9+/=_\-]{16,}[`"']/i,
    unless: /process\.env|process\.env\[|env\./,
    rationale: "Plaintext credentials in source travel with every git clone.",
    remediation:
      "Move to env vars / secret manager. Rotate any value already committed.",
  },
  {
    id: "JS011",
    title: "TLS verification disabled",
    severity: "high",
    cwe: "CWE-295",
    owasp: "A02 Cryptographic Failures",
    pattern:
      /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/,
    rationale: "Disables certificate validation — opens the door to MITM.",
    remediation:
      "Pin a CA bundle, use the system trust store, or fix the misconfigured cert.",
  },
  {
    id: "JS012",
    title: "bcrypt with low cost factor",
    severity: "medium",
    cwe: "CWE-916",
    owasp: "A02 Cryptographic Failures",
    pattern:
      /bcrypt(?:js)?\.(?:hash|hashSync|genSalt|genSaltSync)\s*\(\s*[^,)]*,\s*([0-9]+)/,
    rationale:
      "Cost factor < 10 is too cheap on modern hardware; passwords crack quickly.",
    remediation: "Use ≥ 12 (re-evaluate yearly). Or migrate to argon2id.",
  },
];

/**
 * @param {string} line
 * @returns {boolean}
 */
export function lowBcryptCost(line) {
  const m = line.match(
    /bcrypt(?:js)?\.(?:hash|hashSync|genSalt|genSaltSync)\s*\(\s*[^,)]*,\s*([0-9]+)/,
  );
  if (!m) return false;
  return Number(m[1]) < 10;
}
