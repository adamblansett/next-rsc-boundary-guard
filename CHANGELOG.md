# Changelog

All notable changes to `@adamblansett/next-rsc-boundary-guard` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-29

### Added

- Added `.github/workflows/publish-npm.yml` for Node 24 npm release publishing with OIDC Trusted Publishing (`id-token: write`, `npm >= 11.5.1` check), SLSA `--provenance` attestations, idempotent version checks, and optional `NPM_TOKEN` fallback.

### Changed

- Bumped package version to `0.2.0`.
- Updated CLI/SARIF reported version metadata to `0.2.0`.

## [0.1.0] - 2026-12-08

### Added

- **Static RSC Boundary & Server Action Scanner (`RSC-001`..`RSC-008`)** via `scanFiles` and `scanProject`:
  - `RSC-001`: Non-`NEXT_PUBLIC_` `process.env.*` access in `'use client'` modules.
  - `RSC-002`: Hardcoded secret/token patterns (AWS, OpenAI, Stripe, GitHub, Bearer, PEM) in `'use client'` modules with automatic snippet redaction.
  - `RSC-003`: Server-only imports (`server-only`, `node:fs`, `node:crypto`, `pg`, `mysql2`, `prisma`, `drizzle-orm`) in `'use client'` modules.
  - `RSC-004`: Server Actions accepting input without schema/validation checks.
  - `RSC-005`: Server Actions missing authentication/session verification.
  - `RSC-006`: Server Actions missing rate-limit enforcement.
  - `RSC-007`: Non-serializable values (`Date`, `BigInt`, `Map`, `Set`, functions) returned from Server Actions or passed in Server Component JSX props.
  - `RSC-008`: Raw `error.stack`, database error metadata, or caught error objects leaked from Server Actions.
- **Report Formatters & CLI (`next-rsc-guard`)**:
  - `formatScanReportMarkdown`, `formatScanReportJson`, and `formatScanReportSarif` (SARIF 2.1.0 for GitHub Code Scanning).
  - CLI flags `--format markdown|json|sarif` and `--fail-on critical|high|medium`.
- **Inline Suppression Directives**:
  - Support for `// rsc-guard-ignore RSC-006` and `/* rsc-guard-ignore RSC-001, RSC-006 */` on the same or immediately following line, reporting `suppressedCount` in scan report metadata.
- **Runtime Guards & Serialization Helpers**:
  - `createGuardedServerAction` (Auth -> Rate Limit -> Standard Schema v1 / validator -> RSC Serialization check -> Safe Error Redaction).
  - `MemoryRateLimiter` sliding-window rate limiter.
  - `inspectRscSerialization` and `assertRscSerializable` recursive RSC payload validators.
- **Examples & Documentation**:
  - Added `examples/guarded-action.ts`, `CONTRIBUTING.md`, and `SECURITY.md`.
