# ADR-003: Additional Dependencies Beyond the Pre-Approved Stack

- **Status:** Accepted (2026-12-07)
- **Date:** 2026-12-07
- **Owner:** Architect (Phase 0)

## Context & Need

`GEMINI.md` and `docs/PRD.md` lock the core stack and list a small set of pre-approved additions (`ts-morph`, `Octokit`, `pg_cron`, `pg_net`, `pgmq`, `pgvector`), while requiring an ADR for any other dependency before feature code is written. As noted in `docs/prd-gaps.md` item 4, several core runtime libraries implied by the PRD architecture (HTTP server, SMTP mailer, EdDSA JWTs, Postgres driver, schema validation, test runner, and OpenAPI spec parser/differ) are not explicitly listed in that short pre-approved list.

This ADR batches those baseline Phase 0–2 dependencies for one-pass human review.

## Recommendation

Adopt the following additions for the Node/TypeScript workspace (`apps/api`, `apps/worker`, `packages/shared`, `packages/llm`):

| Dependency | Purpose & PRD Alignment | Alternative Considered | Cost of Leaving |
| --- | --- | --- | --- |
| `express` | HTTP API server for `apps/api` (locked by PRD Architecture & Tech stack constraints). | `fastify`, `hono`, raw `node:http` | Medium: route handlers and middleware wrap standard `(req, res, next)` signatures; isolated to `apps/api`. |
| `nodemailer` | SMTP email delivery for 6-digit login OTPs in `apps/api` (locked by PRD Auth & security section). | `resend`, `postmark`, raw SMTP client | Low: wrapped behind a single `Mailer` interface in `apps/api`; any SMTP/API transport can replace it. |
| `jose` | EdDSA/Ed25519 JWT signing & verification using Node WebCrypto, actively maintained with zero native bindings (PRD Auth requires 15-min EdDSA access JWTs). | `jsonwebtoken` (lacks modern WebCrypto/EdDSA ergonomics), `node:crypto` manual JWS | Low: encapsulated in the token service module in `apps/api`. |
| `zod` | Runtime request/env/LLM structured-output validation with strict TS type inference at trust boundaries. | `valibot`, `arktype`, manual type guards | Low-to-medium: schemas sit at API/LLM boundaries and convert cleanly to TypeScript interfaces. |
| `pg` | `node-postgres` driver with explicit pool/client transactions (`BEGIN`, `SET LOCAL app.org_id`, `COMMIT`) required for `noesis_app` RLS isolation and `noesis_worker` `pgmq` calls. | `postgres` (`postgres.js`), `@supabase/supabase-js` (PostgREST, violates PRD no-PostgREST/explicit-RLS-tx model) | Medium: SQL queries and transaction wrapper live in a thin DB helper module (`apps/api` & `apps/worker`). |
| `vitest` | Fast, TypeScript-native unit and integration test runner across all monorepo workspaces. | `node:test`, `jest` | Low: standard `describe`/`it`/`expect` test syntax migrates easily to `jest` or `node:test`. |
| `@readme/openapi-parser` + custom TS semantic diff module | Dereference/validate OpenAPI 3.x specs and run typed structural semantic diffs (`breaking`, `deprecation`, `additive`) inside `apps/worker` (see ADR-005). | `oasdiff` (Go binary/CLI), `@apidevtools/swagger-parser` (unmaintained predecessor), `openapi-diff` | Low: wrapped behind a single `diffSpecs(fromSpec, toSpec)` interface; can swap in `oasdiff` CLI in `apps/worker` container if needed. |

*(Note: `@types/express`, `@types/nodemailer`, `@types/pg` will be included as `devDependencies` alongside the runtime packages in Phase 1 when feature modules are implemented.)*

## Alternatives Considered

### 1. OpenAPI Diffing: Pure TS (`@readme/openapi-parser` + Custom Semantic Comparator) vs `oasdiff` Binary
- **`@readme/openapi-parser` + custom TypeScript comparator (Recommended):**
  - Runs natively in Node.js (`apps/worker`) without shelling out to a Go binary or baking external binaries into every local dev/test environment.
  - Produces strongly typed Patchwire change records (`kind: 'breaking' | 'deprecation' | 'additive'`, `method`, `path`, `operation_id`, `detail`) directly consumable by `ts-morph` call-site scanners and unit tests.
  - `@readme/openapi-parser` is the actively maintained successor to `@apidevtools/swagger-parser` and handles OpenAPI 3.0/3.1 `$ref` resolution and validation.
- **`oasdiff` (Go CLI binary):**
  - Very mature OpenAPI breaking-change rule catalog (~300+ checks) and fast Go execution.
  - However, requires shipping/pinning a platform-specific Go binary in worker deployment builds and developer workstations (Windows/macOS/Linux), plus parsing CLI JSON output into Patchwire's domain types.
  - **Interaction with ADR-005:** Because ADR-005 recommends running OpenAPI diffing in the Node.js worker (`apps/worker`) rather than Deno Edge Functions, wrapping `oasdiff` as a subprocess later remains a straightforward fallback if the custom TypeScript comparator misses edge-case schema rules.

### 2. JWT Library: `jose` vs `jsonwebtoken`
- `jose` supports EdDSA (`Ed25519`) cleanly via WebCrypto/Node `crypto`, has zero external dependencies, ships first-class TypeScript types, and works identically in Node.js and Edge runtimes. `jsonwebtoken` is CommonJS-first and less ergonomic for EdDSA.

### 3. Postgres Client: `pg` vs `@supabase/supabase-js`
- Per `GEMINI.md` and `docs/PRD.md`, browsers never query PostgREST, there is no Supabase Auth, and the API must wrap every request in a Postgres transaction executing `set_config('app.user_id', ..., true)` and `set_config('app.org_id', ..., true)` as role `noesis_app`. PostgREST (`@supabase/supabase-js`) cannot share an interactive transaction across `set_config` and subsequent queries. Direct SQL over `pg` is mandatory for the tenancy model.

## Trade-offs

- **Custom TS OpenAPI differ scope:** Writing our own semantic diff rules over dereferenced specs means we own rule accuracy and must test thoroughly against 3 historical Stripe releases in M1 (`docs/PRD.md` exit criterion). Conversely, every rule maps 1:1 to what the `ts-morph` scanner can actually locate in TypeScript code, reducing false positives.
- **Minimal dependency footprint:** Limiting additions to these 7 well-known packages keeps supply-chain risk low and keeps `apps/api` and `apps/worker` fast to install and audit.
- **Deferred dependencies:** `apps/web` UI packages (e.g., `react`, `react-dom`, `vite`) and Phase 3–4 worker/sandbox libraries (`@anthropic-ai/sdk`, etc.) will be introduced or covered in their respective phases/ADRs as required (`@anthropic-ai/sdk` is already implied by the locked Anthropic API requirement in `packages/llm`).

## Cost of Leaving

Every recommended package sits behind a narrow module boundary (`apps/api/src/db`, `apps/api/src/auth`, `apps/api/src/mail`, `apps/worker/src/spec-diff`). Replacing any single dependency requires updating only its adapter module and unit tests without schema or cross-workspace rewrites.
