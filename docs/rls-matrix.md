# Patchwire RLS & Privilege Matrix (Phase 1)

This document defines Row-Level Security (RLS), role privileges, and `SECURITY DEFINER` RPC boundaries across all 16 `public.noesis_patchwire_*` tables.

## Global Security Invariants

- **RLS Enabled + Forced:** Every `public.noesis_patchwire_*` table has `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- **No PostgREST / Supabase Auth:** `PUBLIC`, `anon`, and `authenticated` have **zero** privileges on schema `public`, tables, sequences, and functions (both existing and default privileges).
- **Runtime Roles (No `BYPASSRLS`, No `SUPERUSER`):**
  - `noesis_app`: Express API connection role (`LOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`, `NOINHERIT`). Every request executes inside a transaction setting `set_config('app.user_id', ..., true)` and `set_config('app.org_id', ..., true)`.
  - `noesis_worker`: Background worker connection role (`LOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`, `NOINHERIT`). Scopes tenant queries explicitly via `app.org_id` and records audit rows for cross-org jobs. Also holds `USAGE` on `pgmq` and `EXECUTE`/table privileges on `pgmq` queues.
- **Fail-Closed Context:** Missing or empty `app.org_id` / `app.user_id` evaluates `nullif(current_setting(..., true), '')::uuid` to `NULL`. Equality against `NULL` yields `NULL` (falsy in RLS), returning zero rows and rejecting writes.
- **Explicit `WITH CHECK`:** Every `INSERT` and `UPDATE` policy carries an explicit `WITH CHECK` expression so cross-tenant writes or re-parenting `org_id` are rejected.

---

## Table-by-Table RLS & Privilege Matrix

Shorthand used below:
- `CUR_ORG` = `nullif(current_setting('app.org_id', true), '')::uuid`
- `CUR_USER` = `nullif(current_setting('app.user_id', true), '')::uuid`

| # | Table | Scope Mechanism | `noesis_app` Grants | `noesis_worker` Grants | `anon` / `authenticated` / `PUBLIC` | `SELECT` Policy | `INSERT` Policy (`WITH CHECK`) | `UPDATE` Policy (`USING` / `WITH CHECK`) | `DELETE` Policy (`USING`) | Rationale |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `noesis_patchwire_users` | User (`CUR_USER`) or co-member via `memberships` (`CUR_ORG`) | `SELECT, UPDATE` | `SELECT` | None | `id = CUR_USER OR EXISTS (SELECT 1 FROM noesis_patchwire_memberships m WHERE m.user_id = noesis_patchwire_users.id AND m.org_id = CUR_ORG)` | Denied (no grant/policy; created via auth RPC) | `noesis_app`: `USING (id = CUR_USER) WITH CHECK (id = CUR_USER)` | Denied | Users can read themselves and org teammates; can only update their own profile; account creation happens only through OTP verification RPC. |
| 2 | `noesis_patchwire_orgs` | Direct PK `id = CUR_ORG` | `SELECT, UPDATE` | `SELECT` | None | `id = CUR_ORG` | Denied (no grant/policy; created via auth RPC) | `noesis_app`: `USING (id = CUR_ORG) WITH CHECK (id = CUR_ORG)` | Denied | An active session may inspect or update only its own org; org provisioning is controlled by onboarding RPC. |
| 3 | `noesis_patchwire_memberships` | Direct `org_id = CUR_ORG` | `SELECT, INSERT, UPDATE, DELETE` | `SELECT, INSERT, UPDATE, DELETE` | None | `org_id = CUR_ORG` | `org_id = CUR_ORG` | `USING (org_id = CUR_ORG) WITH CHECK (org_id = CUR_ORG)` | `org_id = CUR_ORG` | Org-scoped membership management; `WITH CHECK` blocks attaching or moving memberships across orgs. |
| 4 | `noesis_patchwire_auth_otps` | Denied direct access; `SECURITY DEFINER` RPCs only | **None** | **None** | None | `USING (false)` (deny-all) | `WITH CHECK (false)` (deny-all) | `USING (false) WITH CHECK (false)` (deny-all) | `USING (false)` (deny-all) | Contains sensitive OTP hashes and cross-tenant pre-auth records; zero table privileges plus explicit deny-all policy prevent enumeration or tampering. |
| 5 | `noesis_patchwire_sessions` | Composite `org_id = CUR_ORG AND user_id = CUR_USER` | `SELECT, UPDATE, DELETE` | **None** | None | `org_id = CUR_ORG AND user_id = CUR_USER` | Denied (created only via login/rotate RPCs) | `USING (org_id = CUR_ORG AND user_id = CUR_USER) WITH CHECK (org_id = CUR_ORG AND user_id = CUR_USER)` | `org_id = CUR_ORG AND user_id = CUR_USER` | Sessions contain `refresh_hash` and belong to a specific `(user_id, org_id)`; only auth RPCs mint or rotate sessions. |
| 6 | `noesis_patchwire_audit_log` | Direct `org_id = CUR_ORG` (`noesis_app` append-only); worker cross-org inserts | `SELECT, INSERT` | `SELECT, INSERT` | None | `org_id = CUR_ORG` | `noesis_app`: `org_id = CUR_ORG`; `noesis_worker`: `true` | Denied (no grant/policy) | Denied (no grant/policy) | Immutable audit trail (no `UPDATE`/`DELETE`). `noesis_app` can only read/write its active org; `noesis_worker` may write cross-org audit rows (`WITH CHECK (true)`), while `SELECT` stays org-scoped. |
| 7 | `noesis_patchwire_vendors` | Global read-only catalog (no customer data) | `SELECT` | `SELECT, INSERT, UPDATE, DELETE` | None | `true` | `noesis_worker`: `true` | `noesis_worker`: `USING (true) WITH CHECK (true)` | `noesis_worker`: `true` | Public vendor metadata shared across all tenants; API cannot mutate global vendor definitions. |
| 8 | `noesis_patchwire_spec_snapshots` | Global read-only catalog (no customer data) | `SELECT` | `SELECT, INSERT, UPDATE, DELETE` | None | `true` | `noesis_worker`: `true` | `noesis_worker`: `USING (true) WITH CHECK (true)` | `noesis_worker`: `true` | Versioned vendor OpenAPI snapshots; written only by Spec Watcher/worker, read-only to API. |
| 9 | `noesis_patchwire_changes` | Global read-only catalog (no customer data) | `SELECT` | `SELECT, INSERT, UPDATE, DELETE` | None | `true` | `noesis_worker`: `true` | `noesis_worker`: `USING (true) WITH CHECK (true)` | `noesis_worker`: `true` | Semantic API diffs shared across tenants; written only by worker, read-only to API. |
| 10 | `noesis_patchwire_doc_chunks` | Global read-only catalog (no customer data) | `SELECT` | `SELECT, INSERT, UPDATE, DELETE` | None | `true` | `noesis_worker`: `true` | `noesis_worker`: `USING (true) WITH CHECK (true)` | `noesis_worker`: `true` | Embedded vendor changelog/migration chunks (pgvector); written only by worker, read-only to API. |
| 11 | `noesis_patchwire_installations` | Direct `org_id = CUR_ORG` | `SELECT, INSERT, UPDATE, DELETE` | `SELECT, INSERT, UPDATE, DELETE` | None | `org_id = CUR_ORG` | `org_id = CUR_ORG` | `USING (org_id = CUR_ORG) WITH CHECK (org_id = CUR_ORG)` | `org_id = CUR_ORG` | GitHub App installations bound to one tenant org. |
| 12 | `noesis_patchwire_repos` | Direct `org_id = CUR_ORG` | `SELECT, INSERT, UPDATE, DELETE` | `SELECT, INSERT, UPDATE, DELETE` | None | `org_id = CUR_ORG` | `org_id = CUR_ORG` | `USING (org_id = CUR_ORG) WITH CHECK (org_id = CUR_ORG)` | `org_id = CUR_ORG` | Customer repositories scoped strictly to owning org. |
| 13 | `noesis_patchwire_repo_vendors` | Join via `noesis_patchwire_repos r` (`r.id = repo_id AND r.org_id = CUR_ORG`) | `SELECT, INSERT, UPDATE, DELETE` | `SELECT, INSERT, UPDATE, DELETE` | None | `EXISTS (SELECT 1 FROM noesis_patchwire_repos r WHERE r.id = repo_id AND r.org_id = CUR_ORG)` | `EXISTS (SELECT 1 FROM noesis_patchwire_repos r WHERE r.id = repo_id AND r.org_id = CUR_ORG)` | Same `EXISTS (...)` in both `USING` and `WITH CHECK` | `EXISTS (SELECT 1 FROM noesis_patchwire_repos r WHERE r.id = repo_id AND r.org_id = CUR_ORG)` | Join table lacks `org_id`; policy enforces ownership through parent `repos` row on reads and writes, preventing attaching vendors to another org's repo. |
| 14 | `noesis_patchwire_scans` | Direct `org_id = CUR_ORG` | `SELECT, INSERT, UPDATE, DELETE` | `SELECT, INSERT, UPDATE, DELETE` | None | `org_id = CUR_ORG` | `org_id = CUR_ORG` | `USING (org_id = CUR_ORG) WITH CHECK (org_id = CUR_ORG)` | `org_id = CUR_ORG` | AST call-site scan results contain customer file/symbol data; strictly org-isolated. |
| 15 | `noesis_patchwire_fix_runs` | Direct `org_id = CUR_ORG` | `SELECT, INSERT, UPDATE, DELETE` | `SELECT, INSERT, UPDATE, DELETE` | None | `org_id = CUR_ORG` | `org_id = CUR_ORG` | `USING (org_id = CUR_ORG) WITH CHECK (org_id = CUR_ORG)` | `org_id = CUR_ORG` | LLM patch generation and verification metadata; strictly org-isolated. |
| 16 | `noesis_patchwire_pull_requests` | Direct `org_id = CUR_ORG` | `SELECT, INSERT, UPDATE, DELETE` | `SELECT, INSERT, UPDATE, DELETE` | None | `org_id = CUR_ORG` | `org_id = CUR_ORG` | `USING (org_id = CUR_ORG) WITH CHECK (org_id = CUR_ORG)` | `org_id = CUR_ORG` | Generated PR links and reviewer outcome labels; strictly org-isolated. |

---

## `SECURITY DEFINER` Auth RPCs Rationale

Pre-authentication flows (`POST /auth/otp/request`, `POST /auth/otp/verify`, `POST /auth/refresh`) run before an authenticated `app.user_id` / `app.org_id` context exists, and must access `noesis_patchwire_auth_otps` or mint rows in `users`, `orgs`, `memberships`, `sessions`, and `audit_log` without granting `noesis_app` broad cross-tenant read/write privileges.

All 8 RPCs follow strict `SECURITY DEFINER` hardening:
- Owned by `postgres`.
- Fixed `SET search_path = public, extensions, pg_temp` to block search-path hijacking.
- `EXECUTE` revoked from `PUBLIC`, `anon`, and `authenticated`, and granted **only** to `noesis_app`.

| Function | Purpose & Security Boundary |
| --- | --- |
| `noesis_patchwire_auth_count_recent_otps(p_email, p_ip, p_since)` | Returns only integer `(email_count, ip_count)` aggregates for rate limiting without exposing OTP hashes or rows. |
| `noesis_patchwire_auth_create_otp(p_email, p_code_hash, p_ip, p_expires_at)` | Inserts a single login OTP hash and writes `auth.otp.sent` to `audit_log`. |
| `noesis_patchwire_auth_get_latest_otp(p_email)` | Returns only the latest OTP verification fields `(id, code_hash, attempts, expires_at, consumed_at)` for constant-time HMAC verification in Node. |
| `noesis_patchwire_auth_increment_otp_attempts(p_otp_id)` | Atomically increments `attempts` on failed verification and writes `auth.otp.failed` to `audit_log`. |
| `noesis_patchwire_auth_consume_otp_and_login(p_otp_id, p_email, p_refresh_hash, p_user_agent, p_ip, p_session_expires_at)` | Atomically consumes an unexpired, unconsumed OTP with `attempts < 5`, upserts the user, checks `status = 'active'`, provisions a default org + `'owner'` membership on first login, creates a new session family, and logs `auth.otp.verified`. |
| `noesis_patchwire_auth_rotate_session(p_refresh_hash, p_new_refresh_hash, p_user_agent, p_ip, p_new_expires_at)` | Locks the session row `FOR UPDATE`. If already revoked, revokes the entire `family_id`, logs `auth.session.reuse_detected`, and returns `'reused'`. Rejects expired/disabled sessions; otherwise revokes the old row, inserts the rotated successor, logs `auth.session.refreshed`, and returns `'ok'`. |
| `noesis_patchwire_auth_revoke_family(p_session_id, p_user_id, p_org_id)` | Revokes all active sessions in the caller's `family_id` (matching `(p_user_id, p_org_id)`) and logs `auth.session.logged_out`. |
| `noesis_patchwire_auth_check_session(p_session_id, p_user_id, p_org_id)` | Returns `true` iff the JWT's `sid` exists, matches `(p_user_id, p_org_id)`, has `revoked_at IS NULL`, and is unexpired. |
