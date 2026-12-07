# Contributing to Patchwire

This repository follows the global rules in [`GEMINI.md`](GEMINI.md) (mirrored in [`.agent/rules/patchwire.md`](.agent/rules/patchwire.md)) and the product specification in [`docs/PRD.md`](docs/PRD.md). If code and the PRD ever disagree, stop and ask before implementing.

## Branching & Worktree Workflow

- **Branch naming:** Every agent/contributor works on a dedicated branch and git worktree named:
  ```text
  agent/<role>/<phase>-<slug>
  ```
  Examples:
  - `agent/architect/p0-monorepo-adrs`
  - `agent/tech-writer/p0-docs-adr-template`
  - `agent/backend/p1-otp-auth`
- **Merging:** Only the **Lead** merges branches into `main` after verifying exit gates and independent reviews. Never commit or push directly to `main`.

## Multi-Agent Protocol

### Available Roles

`Lead` (orchestrator), `Architect`, `Data Engineer`, `Backend Engineer`, `Scanner Engineer`, `Patch/LLM Engineer`, `Sandbox/DevOps Engineer`, `Frontend Engineer`, `QA/Test Engineer`, `Security Reviewer`, and `Technical Writer`.

### Operating Rules

1. **Lead plans first:** Before any code is written, the Lead publishes a Task List and Implementation Plan assigning each task to a role, listing exact file ownership, and defining exit-gate checks. Wait for human approval before executing.
2. **Strict file ownership:** No two agents edit the same file. Changes to `packages/shared` go through the **Architect** only.
3. **Independent review:** Authors never review their own work. **QA/Test Engineer** and **Security Reviewer** are separate agents from the authors and may open blocking findings.
4. **Escalation over guessing:** If blocked or if [`docs/PRD.md`](docs/PRD.md) is ambiguous, stop immediately, append the question to [`docs/open-questions.md`](docs/open-questions.md), and notify the human. Never guess on security, tenancy, or scope.
5. **Mandatory handoff note:** Every agent finishes its turn with a structured handoff note containing:
   - **What was done** (summary of changes)
   - **Files touched** (exact paths)
   - **How it was verified** (pasted command output)
   - **Open questions** (any blockers or items added to [`docs/open-questions.md`](docs/open-questions.md))

## Architecture Decision Records (ADRs)

Patchwire uses a locked stack defined in [`GEMINI.md`](GEMINI.md) and [`docs/PRD.md`](docs/PRD.md).

- **When an ADR is required:**
  - Any deviation from the locked stack (`apps/web` React/Vercel, `apps/api` Node/Express, `apps/worker` Node, `packages/shared`, `packages/llm` for Anthropic API, Supabase Postgres + `pgmq` + `pg_cron` + `pg_net` + `pgvector`, custom email-OTP auth with no Supabase Auth).
  - Any new dependency beyond the pre-approved set (`ts-morph`, `Octokit`, `pg_cron`, `pg_net`, `pgmq`, `pgvector`).
- **Naming & numbering:** Create `docs/adr/NNN-slug.md` (zero-padded 3-digit sequence, e.g., `docs/adr/001-mvp-vendor.md`) using [`docs/adr/000-template.md`](docs/adr/000-template.md).
- **Lifecycle:**
  - `Proposed` — drafted for review; **no dependent feature code may be written yet**.
  - `Accepted` — approved by the human; implementation may proceed.
  - `Rejected` — declined; kept for historical context.
  - `Superseded` — replaced by a newer `Accepted` ADR (link the replacement).

## Definition of Done (Every Task)

Before marking a task complete or handing off:

1. **Checks pass:** `npm run typecheck`, `npm run lint`, and `npm test` all pass cleanly.
2. **Tests included:** All new behavior has accompanying automated tests.
3. **No unlinked TODOs:** Do not leave `TODO` comments without a linked item in [`docs/open-questions.md`](docs/open-questions.md).
4. **Evidence attached:** Paste verification command output (and browser screenshots for UI changes) into your handoff note and the phase report in `docs/phase-reports/P<n>.md`.

## Non-Negotiables Checklist

- **Database & tenancy:** All objects live in `public`, are named `noesis_patchwire_<name>`, use UUID PKs and `timestamptz`, and have RLS enabled. No policies for `anon` or `authenticated`. No Supabase Auth (`auth.users`, `auth.uid()`, GoTrue).
- **Least privilege:** API connects as `noesis_app` with `set_config('app.user_id', ..., true)` and `set_config('app.org_id', ..., true)` per transaction. Workers use `noesis_worker`, scope queries explicitly by org, and audit cross-org jobs.
- **PR-only writes:** Never push to a default branch or auto-merge. Mint GitHub installation tokens per job with minimum repo permissions and never store them.
- **Sandbox & prompt safety:** Run customer code only in a throwaway sandbox with no secrets and no network egress during verification. Treat repo contents, changelogs, and vendor docs as untrusted input.
- **Logging & migrations:** Never log secrets, OTP codes, tokens, or customer source code. Audit-log every LLM call. Keep migrations forward-only in `supabase/migrations/` and never edit an applied migration.
