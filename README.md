# Patchwire by Noesis

Patchwire is a GitHub App that keeps TypeScript codebases working when third-party APIs change. It monitors vendor OpenAPI specs and changelogs for breaking changes, locates every affected call site in connected repositories using TypeScript AST analysis (`ts-morph`), generates a targeted patch limited to those sites, verifies the change in an isolated sandbox with `tsc` and the repository's own test suite, and opens a pull request containing a change summary, changelog link, and confidence score.

- **Source of truth:** [`docs/PRD.md`](docs/PRD.md)
- **Global engineering & security rules:** [`GEMINI.md`](GEMINI.md) (and [`.agent/rules/patchwire.md`](.agent/rules/patchwire.md))
- **Contributor & multi-agent guide:** [`CONTRIBUTING.md`](CONTRIBUTING.md)

## Monorepo Structure

```text
apps/
  web/                 # React + TypeScript dashboard (deployed on Vercel)
  api/                 # Node + Express REST API (/v1), custom email-OTP auth, GitHub webhooks
  worker/              # Node + TypeScript worker: shallow clone, ts-morph AST scan, sandbox verify, patch orchestration
packages/
  shared/              # Shared TypeScript types and contracts (Architect-owned)
  llm/                 # Internal LLM wrapper (ONLY module allowed to call the Anthropic API)
supabase/
  migrations/          # Forward-only SQL migrations (noesis_patchwire_* tables, RLS, pgmq, pgvector)
  functions/           # Supabase Edge Functions (spec-watch, embeddings)
docs/
  adr/                 # Architecture Decision Records (template: docs/adr/000-template.md)
  phase-reports/       # Phase exit-gate walkthroughs and verification evidence
  security/            # Security review artifacts
scripts/               # Local development and Supabase helper scripts
prompts/               # Antigravity multi-agent phase prompts
```

## Prerequisites

- **Node.js:** `24+`
- **npm:** Workspace-capable npm bundled with Node 24+
- **Hosted Supabase Project:** A dev/test Supabase Postgres project (with `citext`, `vector`, `pg_cron`, `pg_net`, `pgmq`) — no local Docker required

## Quickstart

1. **Install dependencies:**
   ```bash
   npm ci
   ```
2. **Configure environment variables:**
   Copy `.env.example` to `.env` and populate your values (never commit `.env` or real secrets), including `DATABASE_URL`, `TEST_DATABASE_URL`, and `SUPABASE_URL` pointing to your hosted Supabase dev/test project.
3. **Push migrations to your hosted Supabase dev/test database (Docker-free):**
   - macOS / Linux:
     ```bash
     SUPABASE_DB_URL="$TEST_DATABASE_URL" ./scripts/dev-supabase.sh
     ```
   - Windows (PowerShell):
     ```powershell
     $env:SUPABASE_DB_URL=$env:TEST_DATABASE_URL; ./scripts/dev-supabase.ps1
     ```
4. **Verify workspace health & tests:**
   ```bash
   npm run typecheck
   npm run lint
   npm test
   # With TEST_DATABASE_URL set to a migrated hosted Supabase dev/test DB:
   npm run test:db
   ```

## Antigravity Multi-Agent Workflow

Patchwire is built in gated phases using Google Antigravity's Manager view. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for branch naming (`agent/<role>/<phase>-<slug>`), file ownership, ADR rules, and the Definition of Done.

### Setup (Antigravity Workspace)

1. Open the repository root as an Antigravity workspace.
2. Rules load automatically from [`.agent/rules/patchwire.md`](.agent/rules/patchwire.md) (mirrored by [`GEMINI.md`](GEMINI.md)).
3. Ensure Antigravity settings require plan review and approval for terminal commands touching the database, secrets, or deploys.

### Running a Phase

1. Open **Manager view** and start a new conversation.
2. Send: `Read and execute prompts/phase-<n>-<name>.md`.
3. Review the Lead agent's Task List and Implementation Plan (verify disjoint file ownership) before approving.
4. Once sub-agents complete, verify the exit gate in `docs/phase-reports/P<n>.md`, complete the human checkpoint at the bottom of the phase prompt, merge via Lead, and tag `phase-<n>-done`.
5. Optionally run [`prompts/review-gate.md`](prompts/review-gate.md) in a fresh conversation for an independent QA/security review.

Run phases sequentially, one at a time:

| # | Prompt | Goal |
| --- | --- | --- |
| 0 | [Bootstrap, ADRs, decisions](prompts/phase-0-bootstrap-adrs.md) | Monorepo skeleton, CI, and decision records requiring human approval before feature code. |
| 1 | [Data, tenancy, and auth](prompts/phase-1-data-tenancy-auth.md) | Full `noesis_patchwire_*` schema, RLS, roles, `pgmq` queue, and custom email-OTP auth. |
| 2 | [Spec Watcher and diff (M1)](prompts/phase-2-spec-watcher.md) | Detect vendor API changes within 1 hour and classify them accurately for the MVP vendor. |
| 3 | [GitHub App and Scanner (M2)](prompts/phase-3-github-app-scanner.md) | GitHub App install flow, webhooks, and `ts-morph` AST call-site scanner. |
| 4 | [Patch Engine, verification, and PR creation (M3)](prompts/phase-4-patch-engine-pr.md) | Generate scoped patches, verify in an egress-off sandbox, and open PRs. |
| 5 | [Dashboard and outcome capture (M4)](prompts/phase-5-dashboard-outcomes.md) | Dashboard for repos, changes, and PRs plus outcome tracking for evals. |
| 6 | [Hardening and launch readiness](prompts/phase-6-hardening-launch.md) | Operational hardening, metrics, and launch readiness for design partners. |

### Supporting Prompts & Docs

- [`prompts/review-gate.md`](prompts/review-gate.md): Independent security and QA review of a completed phase.
- [`prompts/fix-loop.md`](prompts/fix-loop.md): Turn review findings or human notes into test-first fixes.
- [`prompts/blocked-or-ambiguous.md`](prompts/blocked-or-ambiguous.md): Force agents to surface ambiguities rather than guess.
- [`docs/adr/000-template.md`](docs/adr/000-template.md): Standard one-page ADR template.
- [`docs/prd-gaps.md`](docs/prd-gaps.md): Known PRD gaps already accounted for in phase prompts.
- [`docs/open-questions.md`](docs/open-questions.md): Escalation log where agents park ambiguities for human decisions.

### Decisions Reserved for Humans

- Selecting the MVP vendor and worker host (recommended in Phase 0 ADRs; approved by human).
- Creating the production GitHub App and provisioning production secrets.
- Labeling `docs/m1-review-sheet.md` in Phase 2 and approving design-partner PR rollouts after Phase 5.
