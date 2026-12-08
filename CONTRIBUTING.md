# Contributing to `@adamblansett/next-rsc-boundary-guard`

Thank you for your interest in contributing! This package is designed to remain lightweight, predictable, and strictly **zero runtime dependencies**.

## Development Setup

Requirements:

- Node.js `>= 20.0.0`
- npm

Clone the repository and install dev dependencies:

```bash
git clone https://github.com/adamblansett/next-rsc-boundary-guard.git
cd next-rsc-boundary-guard
npm install
```

Run the full verification suite:

```bash
npm run lint
npm run typecheck
npm run build
npm test
```

## Project Layout

- `src/scanner/` — Static analyzer (`parser.ts`, `rules.ts`, `sarif.ts`, `index.ts`)
- `src/runtime/` — Serialization inspector (`serialization.ts`) and `MemoryRateLimiter` (`rate-limiter.ts`)
- `src/server-actions/` — `createGuardedServerAction` wrapper and `ServerActionError`
- `src/cli.ts` — `next-rsc-guard` CLI entrypoint
- `fixtures/` — Safe and vulnerable sample Next.js fixtures used by tests and local smoke runs
- `examples/` — Standalone usage examples (excluded from published npm tarball)
- `tests/` — Vitest test suites (`scanner.test.ts`, `cli.test.ts`, `runtime.test.ts`)

## Guidelines for Pull Requests

1. **Keep runtime dependencies at zero.** Do not add packages to `dependencies` in `package.json`.
2. **Maintain TypeScript strictness.** Avoid `any` and follow `consistent-type-imports` (`import type ...`).
3. **Add tests for every change.** New scanner rules, suppression edge cases, CLI flags, or runtime helpers should include Vitest coverage in `tests/`.
4. **Preserve existing public APIs.** Ensure exported symbols from `.` and `./server-actions` remain backward-compatible.
5. **Run all checks before opening a PR:**
   - `npm run lint`
   - `npm run typecheck`
   - `npm run build`
   - `npm test`
   - `npm pack --dry-run` (when modifying package exports or `files`)
