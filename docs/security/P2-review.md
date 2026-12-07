# Patchwire Phase 2 Security Review

**Verdict: PASS (0 Critical, 0 High open findings)** *(Re-audited after remediation of `SEC-P2-01` through `SEC-P2-07`)*

- **Reviewer:** Independent Security Reviewer (did not author any Phase 2 code, migrations, or tests)
- **Initial Review:** 2026-12-07 — **BLOCKED** (0 Critical, 1 High, 3 Medium, 3 Low)
- **Re-Audit:** 2026-12-07 — **PASS** (0 Critical, 0 High, 0 Medium, 0 Low open; 7/7 findings remediated)
- **Scope:** Merged `main` branch Phase 2 deliverables:
  - `supabase/functions/spec-watch/{ssrf.ts,changelog.ts,handler.ts,index.ts}`
  - `apps/worker/src/spec-diff/{parser.ts,differ.ts}` and `apps/worker/src/jobs/diff-spec.ts`
  - `apps/api/src/routes/vendors.ts`
  - `supabase/migrations/20261207000005_phase2_spec_watcher.sql` and `20261207000006_spec_watch_hardening.sql`
  - `supabase/config.toml`, `.env.example`, and `tests/{spec-watcher,rls}/**`

> [!NOTE]
> **Live-Postgres Execution Gate:** `npm run typecheck`, `npm run lint`, and all 77 unit/API/spec-watcher tests pass after the final edits. The live-Postgres suite (`npm run test:db`, including `tests/rls/pg-spec-watcher.test.ts`) requires `TEST_DATABASE_URL` pointing to a migrated hosted Supabase/Postgres instance and was not executed in this local shell because `TEST_DATABASE_URL` is unset. Execute `npm run test:db` against the migrated hosted Supabase instance before tagging Phase 2 complete.

---

## Executive Summary & Audit Matrix (Post-Remediation)

| # | Component & Audited Vectors | Status | Post-Remediation Verification |
| --- | --- | --- | --- |
| 1 | **`spec-watch` Edge Function** (`ssrf.ts`, `changelog.ts`, `handler.ts`, `index.ts`) | **Pass** | `index.ts:224-229` and `handler.ts:132-145` fail closed when `PATCHWIRE_CRON_SECRET` is missing/short (`< 16` chars) and compare SHA-256 digests in constant time (`SEC-P2-01`, `SEC-P2-06`). `ssrf.ts` trims trailing dots (`L170`), parses IPv6 into 8 hextets blocking loopback/IPv4-mapped/IPv4-compatible/ULA/link-local/site-local/multicast/discard/NAT64/documentation/Teredo/6to4 (`L47-135`), requires `resolveHostIps` (`L230-232`), cancels 3xx/oversized bodies (`L263, L284`), and enforces `allowedVendorHosts` (`index.ts:10-14, 231-239`, `SEC-P2-03`). `changelog.ts` strips encoded HTML tags/angle brackets (`L13-26`) and restricts `changelogUrl` strictly to `https:` `<= 2048` chars without credentials (`L38-69`, `SEC-P2-02`). |
| 2 | **Worker OpenAPI Parser, Differ & `diff_spec`** (`parser.ts`, `differ.ts`, `diff-spec.ts`) | **Pass** | `parser.ts` enforces `maxDepth` in `toPlainClone` (`L62-94, 121, 154`), rejects external `$ref`s (`!trimmed.startsWith("#")`, `resolve.external: false`, `resolve.file: false`), strips `__proto__`/`constructor`/`prototype`, and aligns `DEFAULT_MAX_SPEC_BYTES = 32 MB` with `handler.ts:10`. `differ.ts` bounds depth (`MAX_SCHEMA_DEPTH = 6`), cycles (`activePairs`), and per-op comparisons (`MAX_SCHEMA_COMPARISONS_PER_OP = 5000`, `L24, 221-224`). `diff-spec.ts:86-93` asserts `snapshot.vendorId === payload.vendorId`, parameterizes all SQL, and writes `noesis_patchwire_audit_log` rows (`SEC-P2-05`). |
| 3 | **Vendor API Routes** (`apps/api/src/routes/vendors.ts`) | **Pass** | `GET /v1/vendors` and `GET /v1/vendors/:slug/changes` enforce `requireAuth` + `requireRole("viewer")`, validate params/query via Zod (`limit` `1..500`, default `100`, `L174-182, 271`, `SEC-P2-06`), parameterize all SQL, and wrap every `PgVendorStore` query in `withOrgTx`. |
| 4 | **Migrations `005` & `006`** (`20261207000005_*.sql`, `20261207000006_*.sql`) | **Pass** | Shared-DB safe (`noesis_patchwire_*` only; restrictive `storage.objects` policies scoped via `bucket_id is distinct from 'noesis_patchwire_snapshots'`). Migration `006` enforces `public = false` on `storage.buckets` `ON CONFLICT` (`L17-20`), removes `pg_temp` from `noesis_patchwire_fanout_breaking_change` `search_path` (`L28-29`), and adds `public.noesis_patchwire_pgmq_send(text, jsonb)` (`SECURITY DEFINER`, `queue_name = 'noesis_patchwire_jobs'` allowlist, `EXECUTE` granted strictly to `service_role` and `noesis_worker`, `L36-80`, `SEC-P2-04`, `SEC-P2-06`). |

---

## Findings Resolution Register

| ID | Severity | Title | Status | Remediation Verified |
| --- | --- | --- | --- | --- |
| `SEC-P2-01` | **High** | Fail-open cron authentication in `spec-watch` | **Resolved** | `index.ts:224-229` returns `500` if `!cronSecret \|\| cronSecret.length < 16`; `handler.ts:21, 132-137` requires `cronSecret` and fails closed (`401`); `supabase/config.toml:32-33` sets `[functions.spec-watch] verify_jwt = false`; `.env.example:85-87` documents `PATCHWIRE_CRON_SECRET` and `PATCHWIRE_ALLOWED_VENDOR_HOSTS`. |
| `SEC-P2-02` | **Medium** | Unsanitized `href` scheme & entity-decoding order in `changelog.ts` | **Resolved** | `changelog.ts:38-69, 124, 168, 197` validates extracted links via `sanitizeSafeChangelogUrl` (`https:` only, `<= 2048` chars, no credentials); `stripTags` (`L13-26`) decodes entities *before* tag stripping and removes stray `<`/`>`. Covered by `tests/spec-watcher/watcher.test.ts:273-288`. |
| `SEC-P2-03` | **Medium** | SSRF trailing-dot bypass, IPv6 coverage, & optional `resolveHostIps` | **Resolved** | `ssrf.ts:170` strips trailing dots; `L47-135` parses IPv6 into 8 hextets and blocks all reserved/mapped/tunneling ranges; `L230-232` requires `resolveHostIps`; `L263, 284` cancels discarded bodies; `index.ts:10-14, 231-239` enforces `allowedVendorHosts`. Covered by `tests/spec-watcher/watcher.test.ts:27-68`. |
| `SEC-P2-04` | **Medium** | Undefined `/rest/v1/rpc/pgmq_send` enqueue call in `spec-watch` | **Resolved** | `20261207000006_spec_watch_hardening.sql:36-80` defines `public.noesis_patchwire_pgmq_send` (`SECURITY DEFINER`, `owner to postgres`, `set search_path = public, pgmq, extensions`, `queue_name = 'noesis_patchwire_jobs'` allowlist, `EXECUTE` granted only to `service_role` & `noesis_worker`); `index.ts:175` calls `rpc/noesis_patchwire_pgmq_send`. |
| `SEC-P2-05` | **Low** | Pre-parsed `toPlainClone` depth, 32/50 MB mismatch, DAG fan-out, & `vendorId` check | **Resolved** | `parser.ts:62-94, 121` enforces `maxDepth` in `toPlainClone`; `handler.ts:10` aligns `DEFAULT_MAX_SPEC_BYTES = 32 MB`; `differ.ts:24, 221-224` caps comparisons (`MAX_SCHEMA_COMPARISONS_PER_OP = 5000`); `diff-spec.ts:86-93` asserts `snapshot.vendorId === payload.vendorId`. Covered by `tests/spec-watcher/differ.test.ts:115-120`. |
| `SEC-P2-06` | **Low** | Length-dependent secret compare, upload `Content-Type`, `/changes` limit, & bucket conflict | **Resolved** | `handler.ts:85-96` hashes both secrets with SHA-256 before fixed 32-byte XOR; `L13-18, 98-101, 236` restricts snapshot MIME types; `vendors.ts:174-182, 271` bounds `/changes` `limit` (`1..500`, default `100`); `20261207000006_spec_watch_hardening.sql:17-29` enforces `public = false` on conflict and omits `pg_temp` from `fanout_breaking_change`. |
| `SEC-P2-07` | **Low** | Live-Postgres integration coverage for Phase 2 | **Resolved** | `tests/rls/pg-spec-watcher.test.ts` adds live Postgres tests for Stripe 30-min seed, `PgVendorStore`, `noesis_patchwire_pgmq_send` queue allowlist, and `PgDiffSpecStore` + idempotent fan-out (pending live `TEST_DATABASE_URL` run). |

---

## Re-Audit Edge-Case Notes (Non-Blocking)

1. **Web `fetch()` DNS Rebinding Platform Constraint (`ssrf.ts:238, 246-251`):**
   - Standard Web/Deno `fetch()` does not support socket-level IP pinning without breaking TLS SNI/certificate verification. In Phase 2, this TOCTOU window is mitigated by admin-only `noesis_patchwire_vendors` writes plus the `DEFAULT_ALLOWED_VENDOR_HOSTS` (`raw.githubusercontent.com`, `github.com`, `stripe.com`) allowlist enforced in `index.ts:10-14, 231-239` across initial and redirected hops. (If Stripe/GitHub redirects ever target an allowlisted CDN subdomain such as `objects.githubusercontent.com`, add it explicitly via `PATCHWIRE_ALLOWED_VENDOR_HOSTS`.)
2. **Role-Scoped Privilege Assertions in `tests/rls/pg-spec-watcher.test.ts`:**
   - `pg-spec-watcher.test.ts` verifies `PgVendorStore`, `noesis_patchwire_pgmq_send` queue-name validation, and `PgDiffSpecStore` idempotency against `TEST_DATABASE_URL`. Explicitly adding negative `SET LOCAL ROLE noesis_app` / `anon` / `authenticated` `EXECUTE` checks on `noesis_patchwire_pgmq_send` and `noesis_patchwire_fanout_breaking_change` is a good future addition (though grants and revocations in Migrations `005` and `006` are verified by static inspection).

---

## Verification Evidence Observed During Re-Audit

- `npm run typecheck` (`tsc -b`): **Passed** (exit code 0).
- `npm run lint` (`eslint .`): **Passed** (exit code 0).
- `npm test` (`vitest run apps packages tests/auth tests/spec-watcher`): **Passed** — 11 test files, 77 tests passed.
- `npm run test:db` (`vitest run tests/rls`): **Not executed** (`TEST_DATABASE_URL` not configured in local environment).
