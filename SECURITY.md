# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, secret-detection bypasses, or unsafe error-leakage bugs.

Instead, report vulnerabilities privately through **GitHub Security Advisories** on the repository (`Security -> Advisories -> Report a vulnerability`) or by emailing the maintainer directly (`adam.blansett@gmail.com`).

When reporting an issue, please include:

- A minimal reproduction snippet or fixture
- Affected version (`@adamblansett/next-rsc-boundary-guard` version and Node.js version)
- Expected vs. actual behavior and potential impact

We aim to acknowledge reports within 48 hours and provide a fix or mitigation plan promptly.

## Security Design Guarantees

- **100% offline execution:** Both the static scanner and runtime guards make zero outbound network requests and have zero runtime dependencies.
- **Secret redaction in scanner output:** Findings from `RSC-002` automatically redact matched secret values in code snippets before rendering Markdown, JSON, or SARIF reports.
- **Safe Server Action error handling:** `createGuardedServerAction` catches unexpected exceptions and returns a redacted `{ ok: false, error: { code: 'INTERNAL_ERROR', message } }` payload to prevent stack trace or credential leakage across the RSC boundary.
