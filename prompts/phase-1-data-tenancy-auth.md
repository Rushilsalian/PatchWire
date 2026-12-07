# Phase 1: Data, tenancy, and auth

> Run in Antigravity Manager view. Either paste this whole file, or send: `Read and execute prompts/phase-1-data-tenancy-auth.md`.
> Prerequisites: `.agent/rules/patchwire.md` is loaded, `docs/PRD.md` exists, and the previous phase is tagged `phase-0-done`.

**Goal:** The full schema, RLS, roles, queue, and custom email-OTP auth. Everything later depends on tenant isolation being provably correct.
**Agents:** Lead, Data Engineer, Backend Engineer, QA/Test Engineer, Security Reviewer.

---

You are the LEAD AGENT for Phase 1 of Patchwire (FR10, NFR3, audit part of NFR1). Read docs/PRD.md (Data model, Auth and security, API surface) and the Global Rules. ADRs from Phase 0 are accepted. Spawn the agents below, publish the plan, and wait for approval before coding.

AGENTS
- Data Engineer (owns supabase/migrations): 
  1. Migrations for extensions (citext, vector, pg_cron, pg_net, pgmq) and every table in the PRD data model exactly as specified, plus the pgmq queue noesis_patchwire_jobs.
  2. Roles noesis_app and noesis_worker, neither with BYPASSRLS, with least-privilege grants. Revoke everything from anon and authenticated.
  3. RLS enabled on every table. Write docs/rls-matrix.md listing, per table: scope column (org_id directly, via join, via user, or global-read-only), policies for select/insert/update/delete, and why. The PRD's sample policy has no WITH CHECK clause: add one to every write policy. Tables without org_id (memberships, sessions, repo_vendors, global vendor/spec/change/doc tables) must have explicit, reasoned policies. Global tables are read-only to noesis_app.
  4. Seed script with two orgs and users for isolation testing.
- Backend Engineer (owns apps/api auth and db modules):
  1. A withOrgTx(request) helper that opens a transaction and runs set_config('app.user_id', ..., true) and set_config('app.org_id', ..., true) before any query. No query may run outside it.
  2. POST /auth/otp/request: normalize email, rate limit 3/hour per email and 20/hour per IP, 6-digit code via crypto.randomInt, store HMAC-SHA256 with server pepper, 10-minute expiry, send via nodemailer using SMTP_* secrets, identical response whether or not the account exists, audit-log every send.
  3. POST /auth/otp/verify: max 5 attempts per code, constant-time compare, consume on success, create user (and a first org with owner role) on first login.
  4. Sessions: 15-minute EdDSA access JWT (claims sub, org, role, sid); 30-day rotating refresh token stored only as a hash; reuse of a rotated token revokes the whole family_id. httpOnly, Secure, SameSite=Lax cookies; CSRF token on state-changing requests. POST /auth/refresh and POST /auth/logout.
  5. Role middleware (owner, admin, member, viewer) per the API surface table.
  6. Email templates stored in the repo.
- QA/Test Engineer (owns tests/): write failing tests FIRST from the PRD, then confirm they pass after implementation:
  RLS: a session scoped to org A can never read, insert, update, or delete org B rows on any tenant table; anon and authenticated roles get nothing; missing app.org_id returns zero rows; noesis_app cannot bypass RLS.
  Auth: OTP expiry, attempt cap, rate limits, response equality for existing and unknown emails, code single-use, refresh reuse revokes the family, expired and revoked sessions rejected, CSRF enforced, role matrix enforced.
- Security Reviewer (read-only on code, writes docs/security/P1-review.md): adversarial review after the others finish. Check timing leaks, enumeration, pepper handling, JWT algorithm confusion, cookie flags, SQL injection, set_config misuse, transaction leakage across pooled connections, and secret logging. Classify findings Critical/High/Medium/Low. Critical and High block the phase.

EXIT GATE
- All migrations apply cleanly on an empty database.
- RLS isolation suite and auth suite pass in CI.
- docs/rls-matrix.md covers every table.
- Security review has zero Critical or High open findings.
Finish with docs/phase-reports/P1.md.

---

## Human checkpoint (agents: when you reach this point, STOP, report, and wait. Do not start the next phase.)

Skim `rls-matrix.md` and the security review yourself. This is the one phase where a human read is non-negotiable.
