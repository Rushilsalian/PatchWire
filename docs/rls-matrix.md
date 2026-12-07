# Patchwire RLS & Privilege Matrix (Phase 1)

This document defines Row-Level Security (RLS), role privileges, and `SECURITY DEFINER` RPC boundaries across all 16 `public.noesis_patchwire_*` tables.

## Global Security Invariants

- **RLS Enabled + Forced:** Every `public.noesis_patchwire_*` table has `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- **No PostgREST / Supabase Auth:** `PUBLIC`, `anon`, and `authenticated` have **zero** privileges on every `public.noesis_patchwire_*` table, sequence, and function (scoped strictly to `noesis_patchwire_*` objects so sibling apps on a shared Supabase project remain unaffected).
- **Runtime Roles (No `BYPASSRLS`, No `SUPERUSER`, Hardened Credentials):**
  - `noesis_app`: Express API connection role (`NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`, `NOINHERIT`). Migration `004` removes any default password and sets `NOLOGIN`/`PASSWORD NULL` (`SEC-P1-03`); local dev restores `LOGIN` credentials in `supabase/seed.sql`, while staging/production provision vault-managed credentials out-of-band. Every request executes inside a transaction setting `set_config('app.user_id', ..., true)` and `set_config('app.org_id', ..., true)`.
  - `noesis_worker`: Background worker connection role (`NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`, `NOINHERIT`), similarly hardened to `NOLOGIN`/`PASSWORD NULL` in migration `004`. Scopes tenant queries explicitly via `app.org_id` and records audit rows for cross-org jobs. Also holds `USAGE` on `pgmq` and `EXECUTE`/table privileges on `pgmq` queues.
- **Fail-Closed Context:** Missing or empty `app.org_id` / `app.user_id` evaluates `nullif(current_setting(..., true), '')::uuid` to `NULL`. Equality against `NULL` yields `NULL` (falsy in RLS), returning zero rows and rejecting writes.
- **Explicit `WITH CHECK` & Composite Tenant FKs (`SEC-P1-08`):** Every `INSERT` and `UPDATE` policy carries an explicit `WITH CHECK` expression, and tenant child tables (`repos`, `scans`, `fix_runs`, `pull_requests`) enforce composite `(org_id, parent_id)` foreign keys referencing parent `UNIQUE (org_id, id)` constraints (`installations`, `repos`, `scans`, `fix_runs`) so cross-org parent UUIDs are rejected by Postgres itself.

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

All `noesis_patchwire_auth_*` RPCs follow strict `SECURITY DEFINER` hardening:
- Owned by `postgres`.
- Fixed `SET search_path = public, extensions, pg_temp` to block search-path hijacking.
- `EXECUTE` revoked from `PUBLIC`, `anon`, and `authenticated`, and granted **only** to `noesis_app`.

| Function | Purpose & Security Boundary |
| --- | --- |
| `noesis_patchwire_auth_request_otp(p_email, p_code_hash, p_ip, p_since, p_expires_at, p_email_limit, p_ip_limit)` | (`SEC-P1-02`) Acquires transaction-scoped advisory locks on normalized email and IP, enforces atomic per-email and per-IP rate limits with accurate `retry_after_seconds`, supersedes prior unconsumed OTPs, inserts the new OTP hash, and writes `auth.otp.sent` to `audit_log`. |
| `noesis_patchwire_auth_verify_otp_and_login(p_email, p_code_hash, p_refresh_hash, p_user_agent, p_ip, p_session_expires_at, p_max_attempts)` | (`SEC-P1-01`, `SEC-P1-06`, `SEC-P1-07`) Acquires an email advisory lock and `FOR UPDATE` row lock on the single latest OTP, enforces expiry and `attempts < p_max_attempts`, compares `code_hash` via constant-time byte-by-byte XOR, increments `attempts` or consumes OTP + upserts active user + provisions initial org/owner membership + creates session family in one atomic transaction, and logs all failure/success reasons (`auth.otp.failed`, `auth.otp.verified`) uniformly. |
| `noesis_patchwire_auth_mark_otp_delivery_failed(p_otp_id, p_ip)` | (`SEC-P1-06`) Marks an undelivered OTP consumed so it cannot be redeemed and logs `auth.otp.delivery_failed` to `audit_log`. |
| `noesis_patchwire_auth_count_recent_otps(p_email, p_ip, p_since)` | Legacy read-only helper returning integer `(email_count, ip_count)` aggregates without exposing OTP hashes or rows. |
| `noesis_patchwire_auth_create_otp(p_email, p_code_hash, p_ip, p_expires_at)` | Legacy helper inserting a single login OTP hash and writing `auth.otp.sent` to `audit_log` (superseded by `request_otp`). |
| `noesis_patchwire_auth_get_latest_otp(p_email)` | Legacy helper returning only the latest OTP verification fields `(id, code_hash, attempts, expires_at, consumed_at)` (superseded by `verify_otp_and_login`). |
| `noesis_patchwire_auth_increment_otp_attempts(p_otp_id)` | Legacy helper incrementing `attempts` and writing `auth.otp.failed` (superseded by `verify_otp_and_login`). |
| `noesis_patchwire_auth_consume_otp_and_login(p_otp_id, p_email, p_refresh_hash, p_user_agent, p_ip, p_session_expires_at)` | Legacy helper atomically consuming an OTP and minting a session (superseded by `verify_otp_and_login`). |
| `noesis_patchwire_auth_rotate_session(p_refresh_hash, p_new_refresh_hash, p_user_agent, p_ip, p_new_expires_at)` | Locks the session row `FOR UPDATE`. If already revoked, revokes the entire `family_id`, logs `auth.session.reuse_detected`, and returns `'reused'`. Rejects expired/disabled/removed-membership sessions; otherwise revokes the old row, inserts the rotated successor, logs `auth.session.refreshed`, and returns `'ok'`. |
| `noesis_patchwire_auth_revoke_family(p_session_id, p_user_id, p_org_id)` | Revokes all active sessions in the caller's `family_id` (matching `(p_user_id, p_org_id)`) and logs `auth.session.logged_out`. |
| `noesis_patchwire_auth_revoke_by_refresh_hash(p_refresh_hash)` | (`SEC-P1-05`) Locates a session by `refresh_hash` (supporting logout even after the 15-minute access JWT expires), revokes all active rows in its `family_id`, and logs `auth.session.logged_out`. |
| `noesis_patchwire_auth_check_session(p_session_id, p_user_id, p_org_id)` | (`SEC-P1-04`) Returns `true` iff the JWT's `sid` exists, matches `(p_user_id, p_org_id)`, is unrevoked and unexpired, the user has `status = 'active'`, and an active membership row exists for `(org_id, user_id)`. |
| `noesis_patchwire_auth_get_active_session(p_session_id, p_user_id, p_org_id)` | (`SEC-P1-04`) Returns `(active, role)` using live `users.status = 'active'` and `memberships.role` so role downgrades, membership removals, and user deactivation take effect immediately on the next request. |


---

## Phase 2 Additions (Spec Watcher, Snapshots, and Fan-Out)

- **Private Snapshot Bucket (`storage.buckets` / `storage.objects`):** `noesis_patchwire_snapshots` is created with `public = false` (and restrictive `anon`/`authenticated` denial policies where table ownership permits) so vendor OpenAPI snapshots are accessible only to backend service/Edge Function workflows.
- **Idempotency Indexes:**
  - `uq_noesis_patchwire_scans_repo_change` on `noesis_patchwire_scans (repo_id, change_id)` guarantees at-most-one scan row per `(repo, change)`.
  - `uq_noesis_patchwire_changes_dedupe` prevents duplicate `noesis_patchwire_changes` rows on retried `diff_spec` or changelog runs.
- **Fan-Out & Cron Functions:**
  - `public.noesis_patchwire_fanout_breaking_change(p_change_id uuid)`: `SECURITY DEFINER`, `owner to postgres`, `SET search_path = public, pgmq, extensions`, `EXECUTE` granted **only** to `noesis_worker` (revoked from `PUBLIC`, `anon`, `authenticated`, `noesis_app`). Enqueues `scan_repo` jobs onto `noesis_patchwire_jobs` for enabled repos on active installations and records a `worker.fanout` row in `noesis_patchwire_audit_log`.
  - `public.noesis_patchwire_pgmq_send(queue_name text, msg jsonb)`: `SECURITY DEFINER`, `owner to postgres`, `SET search_path = public, pgmq, extensions`, strictly validates `queue_name = 'noesis_patchwire_jobs'`, `EXECUTE` granted **only** to `service_role` and `noesis_worker` (revoked from `PUBLIC`, `anon`, `authenticated`, `noesis_app`).
  - `public.noesis_patchwire_trigger_spec_watch()`: `SECURITY INVOKER` helper invoked every 30 minutes by `pg_cron` job `noesis_patchwire_spec_watch_cron` (`*/30 * * * *`), reading Vault secrets `noesis_patchwire_supabase_url` and `noesis_patchwire_cron_secret` and calling `spec-watch` via `pg_net`.
