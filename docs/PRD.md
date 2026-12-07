# PRD: Patchwire

Dec 7, 2026 · @Rushil

Patchwire by Noesis: the GitHub App that fixes your code when a third-party API changes.

## Pitch

**One-liner.** Patchwire keeps your code working when a third-party API changes: it detects the change, finds every affected call site, and opens a tested pull request.

**Problem.** Dependency bots such as Dependabot and Renovate [only bump version numbers; they do not fix code logic](https://pypi.org/project/apipatch/). Even API-stability leaders ship breaking releases on a schedule: a public analysis reports that [Stripe has done so twice a year since 2024](https://dev.to/xenrai/we-diffed-two-real-stripe-api-specs-679-changes-16-breaking-heres-what-breaks-your-code-3m8k). Teams learn about breaks from production errors, then spend engineer-days on a mechanical migration.

**Solution.** Watch the vendor's spec and changelog. Map each breaking change to exact files and lines in connected repos. Generate a patch limited to those sites, verify it with tsc and the repo's own tests, and open a PR carrying the changelog link and a confidence score. The unit of value is a merged PR with no human edits.

**Why now.** Models can write patches that a compiler and test suite can verify, which makes unattended PRs acceptable to reviewers. The verification gate, not the model, is the product.

**Why Noesis.** It runs on the stack Noesis already operates (TypeScript, Supabase, Vercel), so one engineer can ship and run it.

**Traction.** Pre-launch. The 90-day plan is under Success metrics: 5 design-partner repos, 1 vendor, merge rate measured.

## Market and customer

**ICP.** TypeScript teams of 5 to 200 engineers that run 3 or more paid third-party APIs in production (payments, messaging, LLMs, identity) and have CI with tests.

**Buyer and user.** The engineering manager or platform lead buys. The on-call backend engineer reviews the PRs.

**Job to be done.** When a vendor changes an API, fix my code before production breaks, without spending a sprint on it.

**Bottom-up sizing.** Formula: ARR potential = target orgs x adoption x annual contract value. Every input below is an assumption to validate in the first 20 customer interviews; none is sourced.

| Input | Illustrative value | Status |
| --- | --- | --- |
| Target orgs (TS, GitHub, 3+ vendor APIs) | 50,000 | Assumption |
| Adoption at maturity | 5% | Assumption |
| Annual contract value | $3,600 ($300 per month) | Assumption, see pricing |
| ARR potential | $9.0M | Computed: 50,000 x 5% x $3,600 |

Expansion path: more vendors per org, then Python and Go repos, then a hosted migration-rule library sold to API vendors as a customer-success channel.

## Competitive landscape and moat

Researched 2026-12-07 from public pages; verify before sharing externally. This space already has direct entrants.

| Player | What it does | Gap versus Patchwire |
| --- | --- | --- |
| Dependabot, Renovate | Open PRs that [bump dependency versions](https://pypi.org/project/apipatch/) | Do not rewrite call sites |
| [bumpgen](https://www.ycombinator.com/launches/Kxe-bumpgen-keep-your-code-up-to-date-with-ai) (Xeol, open source) | Generates fixes for breaking changes after a version bump | Triggered by library bumps, not by vendor spec changes |
| [Adaptly](https://github.com/getadaptly/adaptly) | Comments on Dependabot and Renovate PRs about breaking changes | Reviews, does not fix |
| [Okapi](https://producthunt.com/products/okapi-2) | AI agents that fix API breaking changes and open PRs | Direct competitor; launched on Product Hunt, early |
| [Speakeasy](https://speakeasy.com/docs/sdks/guides/sdk-preview-breaking-changes) | Detects breaking changes on API publishers' spec PRs | Serves API publishers, not API consumers |

**Wedge.** Start with one vendor where breaking releases are scheduled and public, and be measurably better there: merge rate without edits, time from spec change to PR. Depth on one vendor beats breadth across many.

**Moat, built over time.**

- Verified-fix corpus: every merged, edited, or closed PR becomes labeled eval data per vendor.
- Per-vendor migration rules distilled from that corpus, which make fixes cheaper and more reliable than a generic model call.
- Trust: a verification gate (tsc and the repo's tests) before any PR exists.

**Where it is weak.** Direct competitors are already live. Model providers or GitHub could add this to existing agents. The moat only exists once the corpus does, so early speed on one vendor matters more than architecture.

## Goals and non-goals

**Goals**

- Detect a vendor spec change within 1 hour of publication.
- At least 60% of generated PRs merge without human edits (MVP vendor).
- PR-only writes: no direct pushes, least-privilege per-repo tokens.

**Non-goals**

- Languages other than TypeScript, auto-merge, SDK generation, hosting specs on behalf of vendors.

## Requirements

| ID | Requirement | Priority |
| --- | --- | --- |
| FR1 | Poll vendor OpenAPI spec or changelog on cron; store versioned snapshots | P0 |
| FR2 | Semantic diff classifying changes as breaking, deprecation, or additive | P0 |
| FR3 | GitHub App: install flow, repo selection, webhooks | P0 |
| FR4 | AST scan (ts-morph) locating call sites of affected endpoints and SDK methods | P0 |
| FR5 | LLM patch limited to located sites; run tsc and repo tests in a sandbox before PR | P0 |
| FR6 | PR with change summary, vendor changelog link, and confidence score | P0 |
| FR7 | React dashboard: repos, detected changes, PR status | P1 |
| FR8 | Store merged, edited, or closed outcome per PR for evals | P1 |
| NFR1 | Idempotent, retryable jobs; every LLM call audit-logged | P0 |
| NFR2 | Scan p95 under 5 minutes for a 100k LOC repo | P1 |
| FR9 | Chunk and embed vendor changelogs and migration guides with pgvector; retrieve relevant chunks as patch context | P1 |
| FR10 | Custom email-OTP login, rotating sessions, org roles (owner, admin, member, viewer) | P0 |
| NFR3 | Every table named noesis\_patchwire\_\<table>, with RLS driven by app.org\_id session settings | P0 |

## Auth and security

**Decision.** No Supabase Auth. There is no auth.users, no GoTrue session, and no auth.uid() in this product. Identity lives in `noesis_patchwire_` tables, and all data access goes through the Express API; browsers never query Postgres or PostgREST directly.

**Email OTP login.**

1. `POST /auth/otp/request`: normalize the email, rate-limit (3 per hour per email, 20 per hour per IP), generate a 6-digit code with `crypto.randomInt`, store its HMAC-SHA256 (server pepper) with a 10-minute expiry, and send it over SMTP. The response is identical whether or not the account exists.
2. `POST /auth/otp/verify`: at most 5 attempts per code, constant-time compare, consume on success, create the user on first login.
3. Session: a 15-minute access JWT (EdDSA; claims `sub`, `org`, `role`, `sid`) plus a 30-day rotating refresh token stored only as a hash. Reuse of a rotated refresh token revokes the whole `family_id`. Cookies are httpOnly, Secure, SameSite=Lax; state-changing requests carry a CSRF token.

**Email delivery over SMTP.** Login codes are sent with nodemailer from the API. Supabase's SMTP setting powers Supabase Auth mail only and is not readable by application code, so the same provider credentials are copied once into server secrets (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`). Templates live in the repo, and every send is recorded in `noesis_patchwire_audit_log`.

**Tenant isolation.**

- Every table has RLS enabled, with no policies for the `anon` or `authenticated` roles, so PostgREST access is denied by default.
- The API connects as `noesis_app` (no BYPASSRLS) and wraps each request in a transaction that runs `set_config('app.user_id', ..., true)` and `set_config('app.org_id', ..., true)`. Policies read those settings.
- Workers use `noesis_worker`, scope every query to an org explicitly, and write an audit row for each cross-org job.
- Global tables (vendors, spec snapshots, changes, doc chunks) hold no customer data.

**Product-specific controls.** GitHub installation tokens are minted per job from the app's private key (a server secret) and never stored. Customer code is cloned into a throwaway sandbox with no secrets and no network egress during verification.

## Architecture

Flow: Spec Watcher detects a change, writes a diff, and fans out one job per installed repo. Scanner finds call sites, Patch Engine proposes and verifies a fix, GitHub service opens the PR.

| Component | Responsibility | Tech |
| --- | --- | --- |
| Spec Watcher | Cron fetch, snapshot, diff | pg\_cron + Edge Function (TS), Supabase Postgres |
| Job queue | Durable, retryable jobs | Supabase Queues (pgmq) |
| GitHub service | Installs, webhooks, branch and PR creation | Express (TS), Octokit |
| Scanner | Shallow clone, AST scan | Node/TS worker, ts-morph |
| Patch Engine | LLM patch, tsc and test verification | Node/TS worker, Anthropic API |
| Dashboard | Repos, changes, PR state | React + TS on Vercel |
| Tenancy | Login, sessions, and per-org isolation | Custom email-OTP auth + RLS |

## Data model

All objects live in `public` and are named `noesis_patchwire_<table>`. UUID primary keys, `timestamptz`, RLS enabled on every table. Embeddings use pgvector at 384 dimensions (Supabase's built-in gte-small model via Edge Functions; the model is swappable behind one module).

**Identity**

```sql
create extension if not exists citext;
create extension if not exists vector;

create table noesis_patchwire_users (
  id uuid primary key default gen_random_uuid(),
  email citext not null unique,
  name text,
  status text not null default 'active' check (status in ('active','disabled')),
  created_at timestamptz not null default now(),
  last_login_at timestamptz
);
create table noesis_patchwire_orgs (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  slug text not null unique,
  plan text not null default 'free' check (plan in ('free','team','business')),
  created_at timestamptz not null default now()
);
create table noesis_patchwire_memberships (
  org_id uuid not null references noesis_patchwire_orgs(id) on delete cascade,
  user_id uuid not null references noesis_patchwire_users(id) on delete cascade,
  role text not null check (role in ('owner','admin','member','viewer')),
  created_at timestamptz not null default now(),
  primary key (org_id, user_id)
);
create table noesis_patchwire_auth_otps (
  id uuid primary key default gen_random_uuid(),
  email citext not null,
  purpose text not null default 'login',
  code_hash text not null,
  attempts int not null default 0,
  ip inet,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);
create index on noesis_patchwire_auth_otps (email, created_at desc);
create table noesis_patchwire_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references noesis_patchwire_users(id) on delete cascade,
  org_id uuid not null references noesis_patchwire_orgs(id) on delete cascade,
  family_id uuid not null,
  rotated_from uuid,
  refresh_hash text not null unique,
  user_agent text,
  ip inet,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);
create table noesis_patchwire_audit_log (
  id bigint generated always as identity primary key,
  org_id uuid,
  actor_user_id uuid,
  action text not null,
  target_type text,
  target_id text,
  meta jsonb not null default '{}',
  created_at timestamptz not null default now()
);
```

**Vendors, specs, and changes (global, no customer data)**

```sql
create table noesis_patchwire_vendors (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  name text not null,
  spec_url text,
  changelog_url text,
  spec_format text not null default 'openapi' check (spec_format in ('openapi','changelog_only')),
  poll_interval_min int not null default 60,
  etag text,
  last_polled_at timestamptz
);
create table noesis_patchwire_spec_snapshots (
  id uuid primary key default gen_random_uuid(),
  vendor_id uuid not null references noesis_patchwire_vendors(id) on delete cascade,
  version_label text,
  content_hash text not null,
  storage_path text not null,
  fetched_at timestamptz not null default now(),
  unique (vendor_id, content_hash)
);
create table noesis_patchwire_changes (
  id uuid primary key default gen_random_uuid(),
  vendor_id uuid not null references noesis_patchwire_vendors(id) on delete cascade,
  from_snapshot_id uuid references noesis_patchwire_spec_snapshots(id),
  to_snapshot_id uuid not null references noesis_patchwire_spec_snapshots(id),
  kind text not null check (kind in ('breaking','deprecation','additive')),
  method text,
  path text,
  operation_id text,
  detail jsonb not null default '{}',
  detected_at timestamptz not null default now()
);
create index on noesis_patchwire_changes (vendor_id, detected_at desc);
create table noesis_patchwire_doc_chunks (
  id uuid primary key default gen_random_uuid(),
  vendor_id uuid not null references noesis_patchwire_vendors(id) on delete cascade,
  change_id uuid references noesis_patchwire_changes(id) on delete set null,
  source_url text not null,
  content text not null,
  embedding vector(384) not null,
  created_at timestamptz not null default now()
);
create index on noesis_patchwire_doc_chunks using hnsw (embedding vector_cosine_ops);
```

**Customer repos, scans, fixes, and PRs (tenant-scoped, carry org\_id for RLS)**

```sql
create table noesis_patchwire_installations (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references noesis_patchwire_orgs(id) on delete cascade,
  github_installation_id bigint not null unique,
  account_login text not null,
  status text not null default 'active' check (status in ('active','suspended','removed')),
  created_at timestamptz not null default now()
);
create table noesis_patchwire_repos (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references noesis_patchwire_orgs(id) on delete cascade,
  installation_id uuid not null references noesis_patchwire_installations(id) on delete cascade,
  github_repo_id bigint not null unique,
  full_name text not null,
  default_branch text not null default 'main',
  enabled boolean not null default true
);
create table noesis_patchwire_repo_vendors (
  repo_id uuid not null references noesis_patchwire_repos(id) on delete cascade,
  vendor_id uuid not null references noesis_patchwire_vendors(id) on delete cascade,
  detected_via text not null check (detected_via in ('sdk_import','api_host','env_var','manual')),
  sdk_package text,
  primary key (repo_id, vendor_id)
);
create table noesis_patchwire_scans (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references noesis_patchwire_orgs(id) on delete cascade,
  repo_id uuid not null references noesis_patchwire_repos(id) on delete cascade,
  change_id uuid not null references noesis_patchwire_changes(id),
  status text not null default 'queued' check (status in ('queued','running','done','failed')),
  call_sites jsonb not null default '[]',
  error text,
  started_at timestamptz,
  finished_at timestamptz
);
create table noesis_patchwire_fix_runs (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references noesis_patchwire_orgs(id) on delete cascade,
  scan_id uuid not null references noesis_patchwire_scans(id) on delete cascade,
  status text not null default 'queued' check (status in ('queued','running','verified','failed')),
  model text,
  confidence numeric(4,3),
  verify jsonb not null default '{}',
  patch_path text,
  tokens_in int,
  tokens_out int,
  cost_usd numeric(10,4),
  created_at timestamptz not null default now()
);
create table noesis_patchwire_pull_requests (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references noesis_patchwire_orgs(id) on delete cascade,
  fix_run_id uuid not null references noesis_patchwire_fix_runs(id),
  repo_id uuid not null references noesis_patchwire_repos(id) on delete cascade,
  github_pr_number int not null,
  url text not null,
  state text not null default 'open' check (state in ('open','merged','closed')),
  human_edited boolean,
  opened_at timestamptz not null default now(),
  merged_at timestamptz,
  closed_at timestamptz,
  unique (repo_id, github_pr_number)
);
```

**Queue and RLS**

```sql
select pgmq.create('noesis_patchwire_jobs');

-- enable RLS on every product table
do $$ declare t text; begin
  for t in select tablename from pg_tables
    where schemaname = 'public' and tablename like 'noesis_patchwire\_%' loop
    execute format('alter table %I enable row level security', t);
  end loop;
end $$;

-- tenant policy template (repeat per table that carries org_id)
create policy org_isolation on noesis_patchwire_repos
  using (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
```

## API surface

REST over HTTPS, JSON, versioned under `/v1`. Auth is the access-token cookie or `Authorization: Bearer`; roles are checked per org.

| Method and path | Purpose | Minimum role |
| --- | --- | --- |
| POST /auth/otp/request | Send a login code | none |
| POST /auth/otp/verify | Exchange a code for a session | none |
| POST /auth/refresh | Rotate the refresh token | refresh cookie |
| POST /auth/logout | Revoke the session family | member |
| GET /v1/vendors | Supported vendors and poll status | viewer |
| GET /v1/vendors/:slug/changes | Detected changes, filter by kind and since | viewer |
| GET /v1/github/install-url | Start the GitHub App install | admin |
| POST /v1/github/install/callback | Bind an installation to the org | admin |
| GET /v1/repos | Connected repos and their vendors | viewer |
| PATCH /v1/repos/:id | Enable or disable, choose vendors | admin |
| GET /v1/scans/:id | Scan result with call sites | viewer |
| GET /v1/pull-requests | PRs with state, confidence, and outcome | viewer |
| POST /v1/pull-requests/:id/feedback | Record reviewer verdict and notes | member |
| POST /webhooks/github | GitHub App events, HMAC-verified | signature |

**Scheduled and queued work.** `pg_cron` calls the `spec-watch` Edge Function through `pg_net` every `poll_interval_min` per vendor. A detected change enqueues `scan_repo` jobs on `noesis_patchwire_jobs`; each scan enqueues `generate_fix`, which on a verified patch enqueues `open_pr`. Jobs are idempotent on (repo, change).

## Business model and go-to-market

**Pricing hypothesis** (to be tested in design-partner conversations):

| Plan | Price | Includes |
| --- | --- | --- |
| Free | $0 | 1 repo, 1 vendor, PRs opened as drafts |
| Team | $300 per month | 10 repos, 5 vendors, ready-for-review PRs, Slack alerts |
| Business | Custom | Unlimited repos, SSO later, audit export, priority vendor requests |

**Unit economics.** Each fix run records tokens and cost in `noesis_patchwire_fix_runs.cost_usd`. Target: under $1.50 of model and compute cost per merged PR, which keeps gross margin above 80% on the Team plan at typical volume (assumption).

**Go-to-market.**

- GitHub Marketplace listing as the install channel.
- A public breaking-change tracker for the MVP vendor: free, indexed, and a lead source for teams that depend on that vendor.
- Five design partners recruited from founder networks and TypeScript communities, free for 90 days in exchange for PR feedback and a case study.
- Outbound to teams that have publicly described API migration pain.

**First 10 customers.** 5 design partners, then convert at least 3 to paid by day 90, then 5 more from the tracker and Marketplace.

## Success metrics

**North star:** PRs merged with zero human edits per week.

| Metric | Definition | 90-day target | Source |
| --- | --- | --- | --- |
| Design-partner repos | Repos with the App installed and a vendor enabled | 5 | `noesis_patchwire_repos` |
| Detection latency | Vendor spec publish to change recorded | under 1 hour | `changes.detected_at` |
| Change-to-PR latency | Change recorded to PR opened, median | under 6 hours | `pull_requests.opened_at` |
| Clean merge rate | Merged PRs with `human_edited = false` over PRs opened | at least 60% | `pull_requests` |
| False-positive rate | PRs opened on code a vendor change did not affect | under 10% | reviewer feedback |
| Cost per merged PR | Sum of `fix_runs.cost_usd` over merged PRs | under $1.50 | `fix_runs` |
| Paid conversions | Design partners on a paid plan | 3 | `orgs.plan` |

## Tech stack constraints

This product is built only on the existing stack. Any deviation needs a one-page ADR (need, alternatives, cost of leaving) approved before code is written.

| Layer | Locked choice |
| --- | --- |
| Language | TypeScript (strict) in web, API, workers, and a shared types package |
| Frontend | React + TS, deployed on Vercel |
| API and workers | Node + Express |
| Data and queue | Supabase Postgres with RLS on every table; Supabase Queues (pgmq) for jobs; no Supabase Auth |
| LLM | Anthropic API behind a single internal module |
| Not used here | MSSQL, Flutter |
| Scheduling | pg\_cron triggers Edge Functions via pg\_net |
| Vectors | pgvector: chunk and embed vendor docs and changelogs in Postgres |
| Auth and email | Custom email OTP in Express; mail via nodemailer using the Supabase project's SMTP provider credentials |

Pre-approved additions: ts-morph, Octokit, and the Supabase extensions pg\_cron, pg\_net, pgmq, pgvector.

Open infra decision: scheduling, queues, and spec diffing run inside Supabase (pg\_cron, Supabase Queues, Edge Functions). Clone-and-test jobs exceed Edge Function limits and need git plus a sandbox, so only that worker runs as a Node container on a Node-capable host (Fly, Railway, or Render). Choosing one needs an ADR; the code stays Node + TS either way.

## Milestones, risks, open questions

| Milestone | Weeks | Scope | Exit criterion |
| --- | --- | --- | --- |
| M1 | 1-2 | Spec Watcher and diff for one vendor | Diff of 3 historical spec versions matches manual review |
| M2 | 3-4 | GitHub App and Scanner | Correct call-site list on 3 sample repos |
| M3 | 5-6 | Patch Engine, verification, PR creation | PR opened on a seeded breaking change with tsc passing |
| M4 | 7-8 | Dashboard and outcome capture | 10 real PRs opened; merge rate measured |

**Risks**

- Behavior changes absent from the OpenAPI spec are missed: add changelog parsing as a second signal.
- A patch compiles but changes semantics: require passing tests, open low-confidence fixes as draft PRs.
- Running untrusted repo code: isolated container, no secrets, egress off.

**Open questions**

- [ ] Which vendor API is the MVP target?
- [ ] Which worker host (ADR)?
