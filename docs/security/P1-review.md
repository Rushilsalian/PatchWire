# Patchwire Phase 1 Security Review

**Verdict: PASS (0 Critical, 0 High open findings)** *(Re-audited after remediation of `SEC-P1-01` through `SEC-P1-11`)*

- **Reviewer:** Independent Security Reviewer (did not author any Phase 1 code, migrations, or tests)
- **Initial Review:** 2026-12-07 — **BLOCKED** (0 Critical, 2 High, 5 Medium, 4 Low)
- **Re-Audit:** 2026-12-07 — **PASS** (0 Critical, 0 High, 0 Medium, 0 Low open; 11/11 findings remediated)
- **Scope:** Merged `main` branch — Postgres migrations (`001`–`004`), `supabase/seed.sql`, `docs/rls-matrix.md`, `.env.example`, `apps/api/src/**`, `packages/shared/src/**`, and `tests/**`

> [!NOTE]
> **Live-Postgres Execution Gate:** `npm run typecheck`, `npm run lint`, and all 58 unit/HTTP auth/CSRF/RBAC tests pass after the final edits. The two live-Postgres suites (`tests/rls/rls-isolation.test.ts` and `tests/rls/pg-auth-rpc.test.ts`) could not execute in this local review environment because Docker/Postgres is not running on `127.0.0.1:54322` (`ECONNREFUSED`). Both live-DB suites must execute and pass against a migrated Postgres instance in CI before tagging Phase 1 complete.

---

## Executive Summary & Threat Vector Audit Matrix (Post-Remediation)

| # | Audited Threat Vector | Status | Post-Remediation Verification |
| --- | --- | --- | --- |
| 1 | **Timing leaks** | **Pass** | `verifyOtpHash` (`apps/api/src/auth/otp.ts:36-51`), `verifyCsrfTokens` (`apps/api/src/auth/session.ts:43-56`), and `noesis_patchwire_auth_verify_otp_and_login` (`20261207000004_auth_security_hardening.sql:291-310`, constant-time byte-by-byte XOR) perform constant-time comparisons. Single-RPC execution and uniform `audit_log` writes eliminate the prior cross-transaction timing differential (`SEC-P1-07` fixed). |
| 2 | **Email / user enumeration** | **Pass** | `POST /auth/otp/request` returns identical `200` status and JSON body (`GENERIC_OTP_REQUEST_MESSAGE`) for existing, unknown, and disabled emails. `POST /auth/otp/verify` returns generic `401 Invalid or expired login code` for missing, expired, maxed-out, wrong-code, and disabled-user attempts (`routes/auth.ts:203-206`, `20261207000004_auth_security_hardening.sql:355-373`). |
| 3 | **OTP pepper & hashing** | **Pass** | `generateOtpCode` uses `crypto.randomInt(0, 1_000_000)`; `hashOtpCode` uses HMAC-SHA256 bound to `normalizeEmail(email)` and `OTP_PEPPER` (`min(16)`); `noesis_patchwire_auth_request_otp` supersedes prior unconsumed OTPs; `noesis_patchwire_auth_verify_otp_and_login` enforces 10-min expiry, 5-attempt cap, and single-use consumption atomically under advisory + `FOR UPDATE` locks (`SEC-P1-01` fixed). |
| 4 | **JWT algorithm confusion & validation** | **Pass** | `signAccessToken` signs 15-min `EdDSA` tokens with `iss: "patchwire"`, `aud: "patchwire-api"`; `verifyAccessToken` enforces `algorithms: ["EdDSA"]`, `issuer`, `audience`, `requiredClaims: ["exp", "iat", "sub"]`, `z.string().uuid()` on `sub`/`org`/`sid`, and caches `CryptoKey`s (`apps/api/src/auth/jwt.ts:6-121`, `SEC-P1-09` fixed). `noesis_patchwire_auth_get_active_session` checks live `users.status = 'active'` and `memberships.role` on every request (`SEC-P1-04` fixed). |
| 5 | **Cookie flags & CSRF** | **Pass** | `pw_access` (`HttpOnly; Secure; SameSite=Lax; Path=/`), `pw_refresh` (`HttpOnly; Secure; SameSite=Lax; Path=/auth`), and `pw_csrf` (`Secure; SameSite=Lax; Path=/`). `requireCsrf` runs on `/auth/refresh`, `/auth/logout` (before auth checks), and non-safe methods. CORS strictly checks `origin === deps.config.webOrigin`. Security headers (`Cache-Control: no-store` on `/auth/*`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) are set (`SEC-P1-05`, `SEC-P1-10` fixed). |
| 6 | **SQL injection & `SECURITY DEFINER` safety** | **Pass** | All `pg` queries use `$1..$N` parameters. All `noesis_patchwire_auth_*` RPCs (including the 6 added/updated in Migration `004`) are `SECURITY DEFINER`, owned by `postgres`, lock `SET search_path = public, extensions, pg_temp`, contain static parameterized SQL only, and revoke `EXECUTE` from `PUBLIC`, `anon`, and `authenticated`. |
| 7 | **`set_config` misuse & pooled connection leakage** | **Pass** | `withOrgTx` wraps every query in `BEGIN`, transaction-local `set_config('app.user_id', $1, true)` / `set_config('app.org_id', $2, true)`, `COMMIT`/`ROLLBACK`, and `client.release(true)` on rollback error (`apps/api/src/db/tx.ts:34-64`). Every `noesis_patchwire_*` table has `ENABLE` + `FORCE ROW LEVEL SECURITY`, `WITH CHECK` write policies, `NOBYPASSRLS` roles, and composite `(org_id, id)` tenant FKs (`SEC-P1-08` fixed). |
| 8 | **Secret logging & trust boundaries** | **Pass** | No OTP codes, refresh tokens, `OTP_PEPPER`, `JWT_PRIVATE_KEY`, `SMTP_PASS`, or `DATABASE_URL` are logged or stored in plaintext. Migration `004` strips default role passwords (`SEC-P1-03` fixed), and all OTP failure and SMTP delivery-failure events are logged in Postgres `audit_log` (`SEC-P1-06` fixed). |
| 9 | **Concurrency / Race conditions & IP spoofing** | **Pass** | `noesis_patchwire_auth_request_otp` (`SEC-P1-02`), `noesis_patchwire_auth_verify_otp_and_login` (`SEC-P1-01`), and `noesis_patchwire_auth_rotate_session` (`FOR UPDATE`) serialize concurrent transitions atomically. `TRUST_PROXY` is validated in `config.ts:9-31` (rejecting unsafe `TRUST_PROXY=true`) and applied in `app.ts:25`. |

---

## Findings Resolution Register

| ID | Severity | Title | Status | Remediation Verified |
| --- | --- | --- | --- | --- |
| `SEC-P1-01` | **High** | TOCTOU race in `POST /auth/otp/verify` bypassing 5-attempt cap + missing verify rate limit | **Resolved** | `noesis_patchwire_auth_verify_otp_and_login` (`20261207000004_auth_security_hardening.sql:178-443`) locks via `pg_advisory_xact_lock` + `FOR UPDATE`, compares hex digests via constant-time byte XOR, and atomically increments `attempts` or consumes OTP + creates session. `routes/auth.ts:33-34, 73-80, 177-184` adds `verifyRateLimiter` (`10/hr` email, `30/hr` IP). `InMemoryAuthStore.getLatestOtp` (`store.ts:386-408`) now matches Postgres. |
| `SEC-P1-02` | **High** | Non-atomic rate limit check in `POST /auth/otp/request` & unconfigured `trust proxy` | **Resolved** | `noesis_patchwire_auth_request_otp` (`20261207000004_auth_security_hardening.sql:63-171`) enforces atomic email/IP limits under deterministic advisory locks (`email` then `ip`), returns remaining `retry_after_seconds`, and supersedes prior unconsumed OTPs. `config.ts:9-31` parses `TRUST_PROXY` (rejecting `'true'`), `app.ts:25` calls `app.set("trust proxy", ...)`, and `.env.example:17` documents it. |
| `SEC-P1-03` | **Medium** | Hardcoded default role passwords in Migration `001` | **Resolved** | Migration `004:9-10` runs `alter role noesis_app with password null nologin;` and `alter role noesis_worker with password null nologin;`. Local dev login credentials are restored only in `supabase/seed.sql:9-10` with explicit warnings against running in staging/prod. |
| `SEC-P1-04` | **Medium** | `check_session` did not verify live `users.status` or `memberships.role` | **Resolved** | `noesis_patchwire_auth_check_session` and `noesis_patchwire_auth_get_active_session` (`004:498-549`) join `users` (`status = 'active'`) and `memberships`. `middleware.ts:82-105` overrides `claims.role` with live `m.role` on every request. |
| `SEC-P1-05` | **Medium** | `POST /auth/logout` failed when 15-min access JWT was expired | **Resolved** | `routes/auth.ts:314-371` runs `requireCsrf` first, revokes via active access JWT or falls back to `pw_refresh` cookie (`noesis_patchwire_auth_revoke_by_refresh_hash`, `004:554-595`), and always calls `clearAuthCookies(res)`. |
| `SEC-P1-06` | **Medium** | `PgAuthStore.recordAudit` dropped pre-auth failures & masked SMTP failures | **Resolved** | `verify_otp_and_login` logs all failure reasons (`not_found_or_expired`, `max_attempts`, `invalid_code`, `user_disabled`), and `noesis_patchwire_auth_mark_otp_delivery_failed` (`004:448-493`) marks undelivered OTPs consumed and logs `auth.otp.delivery_failed`. |
| `SEC-P1-07` | **Medium** | Timing side channel on `POST /auth/otp/verify` for active pending OTPs | **Resolved** | Single-RPC verification (`verify_otp_and_login`) executes a single Postgres transaction with uniform `audit_log` inserts on both invalid/expired and wrong-code paths. |
| `SEC-P1-08` | **Low** | Single-column tenant FKs lacked composite `(org_id, id)` checks | **Resolved** | Migration `004:16-58` adds `UNIQUE (org_id, id)` on parent tables and composite `(org_id, parent_id)` FKs on `repos`, `scans`, `fix_runs`, and `pull_requests`. |
| `SEC-P1-09` | **Low** | Optional `exp`/`iat`, missing UUID/`iss`/`aud` validation, per-request PEM import | **Resolved** | `apps/api/src/auth/jwt.ts:6-121` enforces UUIDs on `sub`/`org`/`sid`, required `exp`/`iat`, `iss`/`aud`, `requiredClaims: ["exp", "iat", "sub"]`, and bounded `CryptoKey` caching. |
| `SEC-P1-10` | **Low** | `pw_refresh` path `/`, missing `Cache-Control: no-store` & security headers | **Resolved** | `session.ts:11, 76, 98` scopes `pw_refresh` to `path: "/auth"`; `routes/auth.ts:82-85` adds `Cache-Control: no-store`; `app.ts:28-29` adds `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. |
| `SEC-P1-11` | **Low** | `PgAuthStore` & `noesis_patchwire_auth_*` RPCs lacked live-Postgres tests | **Resolved** | `tests/rls/pg-auth-rpc.test.ts` tests concurrent `requestOtpAtomic`, concurrent `verifyOtpAndLoginAtomic`, live role/status checks, rotation/reuse, logout by refresh hash, delivery failure, and composite FKs against Postgres (pending live DB run in CI). |

---

## Re-Audit Regression & Edge-Case Verification Notes

1. **Advisory-Lock Deadlock Ordering (`20261207000004_auth_security_hardening.sql:93-96, 227`):**
   - `noesis_patchwire_auth_request_otp` consistently acquires `'otp-req-email:' || lower(p_email::text)` before `'otp-req-ip:' || host(p_ip)`. `noesis_patchwire_auth_verify_otp_and_login` uses a disjoint namespace `'otp-verify:' || lower(p_email::text)`. No cyclic lock-acquisition order exists.
2. **PL/pgSQL Hex Decoding Edge Cases (`20261207000004_auth_security_hardening.sql:291-310`):**
   - Invalid hex or odd-length inputs in `decode(..., 'hex')` raise `invalid_parameter_value`, which is caught and mapped to `'\x'::bytea` (length `0`). The guard `octet_length(v_expected) = 0 or octet_length(v_expected) <> octet_length(v_actual)` fails closed (`v_diff := 1`), and valid 32-byte digests are compared across all `0..31` bytes using `get_byte` XOR accumulation without early exit.
3. **`verifyRateLimiter` Deployment Scope (`apps/api/src/routes/auth.ts:73-80`):**
   - `verifyRateLimiter` defaults to `InMemoryOtpRateLimiter` (`10/hr` email, `30/hr` IP), which is per-API-process in multi-instance deployments. This is acceptable as HTTP-layer flood protection because the authoritative 5-attempt-per-OTP cap is enforced atomically in Postgres (`noesis_patchwire_auth_verify_otp_and_login`).
4. **`revokeSessionByRefreshHash` Idempotency Parity (`store.ts:623-638` vs `004:554-595`):**
   - On a repeated `/auth/logout` with an already-revoked `pw_refresh` cookie, `noesis_patchwire_auth_revoke_by_refresh_hash` returns `true` (`200`) while `InMemoryAuthStore.revokeSessionByRefreshHash` returns `false` (`401`). Both keep the session family revoked and clear cookies (benign parity note, non-security).

---

## Verification Evidence Observed During Re-Audit

- `npm run typecheck` (`tsc -b`): **Passed** (exit code 0).
- `npm run lint` (`eslint .`): **Passed** (exit code 0).
- `npx vitest run apps/api/src/index.test.ts tests/auth/auth-flow.test.ts tests/auth/rbac-csrf.test.ts`: **Passed** — 3 test files, 58 tests passed.
- `npx vitest run tests/rls/rls-isolation.test.ts tests/rls/pg-auth-rpc.test.ts`: **Failed / Skipped** — 11 tests skipped (`7` in `rls-isolation.test.ts`, `4` in `pg-auth-rpc.test.ts`) due to `connect ECONNREFUSED 127.0.0.1:54322` (no local Postgres instance running during re-audit).
