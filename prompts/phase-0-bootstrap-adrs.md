# Phase 0: Bootstrap, ADRs, decisions

> Run in Antigravity Manager view. Either paste this whole file, or send: `Read and execute prompts/phase-0-bootstrap-adrs.md`.
> Prerequisites: `.agent/rules/patchwire.md` is loaded, `docs/PRD.md` exists, (first phase, no earlier phase needed).

**Goal:** Repo skeleton, CI, and the decision records the PRD says must be approved before code. No feature code.
**Agents:** Lead, Architect, Sandbox/DevOps Engineer, Technical Writer.

---

You are the LEAD AGENT for Phase 0 of Patchwire. Read docs/PRD.md and the Global Rules first. Use the Manager to spawn the agents below and run them in parallel. Publish your Task List and Implementation Plan for approval before any file is created.

AGENTS
- Architect: create the monorepo skeleton: apps/web, apps/api, apps/worker, packages/shared, packages/llm, supabase/{migrations,functions}, docs/{adr,phase-reports}. TypeScript strict base config, ESLint, Vitest, path aliases. Own packages/shared and root configs.
- Sandbox/DevOps Engineer: GitHub Actions CI (install, typecheck, lint, test), .env.example listing every secret named in the PRD (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM, OTP pepper, JWT keys, GitHub App id/private key/webhook secret, Anthropic key), and a local dev script that starts Supabase locally. Own .github/ and scripts/.
- Technical Writer: README, CONTRIBUTING (branch naming, agent protocol), and the ADR template (need, alternatives, cost of leaving).
- Architect and DevOps jointly draft these ADRs as PROPOSALS ONLY, with a recommendation and trade-offs, for the human to approve:
  ADR-001 MVP vendor. Candidates must publish a machine-readable spec on a schedule. Evaluate Stripe first (the PRD cites its twice-yearly breaking releases) and one alternative. Include spec URL, changelog URL, release cadence, and SDK package names.
  ADR-002 Worker host for clone-and-test jobs (Fly, Railway, or Render): git availability, container isolation, per-job egress control, ephemeral disks, cost.
  ADR-003 Dependency list beyond the pre-approved set. Expected: express, nodemailer, a JWT library supporting EdDSA, a validation library, a Postgres client, vitest, and an OpenAPI diff approach. One ADR, one line per dependency with justification.
  ADR-004 Sandbox verification design. The PRD requires no egress during verification, but repos need dependencies installed. Propose: dependency install in a first step through an allowlisted registry proxy, then tsc and tests in a second step with egress fully off. Cover lockfile-only installs and install scripts.
  ADR-005 Where semantic OpenAPI diffing runs (Edge Function on Deno versus a worker), given Edge Function limits and library compatibility.

CONSTRAINTS
Do not write feature code, migrations, or endpoints. Do not pick the vendor or host yourself; recommend and stop.

EXIT GATE (prove each with evidence)
- Fresh clone: install, typecheck, lint, test all pass locally and in CI.
- .env.example covers every secret in the PRD.
- Five ADRs exist in docs/adr/ with status "Proposed".
Finish with docs/phase-reports/P0.md and a short list of decisions I must make.

---

## Human checkpoint (agents: when you reach this point, STOP, report, and wait. Do not start the next phase.)

Approve or amend ADR-001 to ADR-005. Answer the two open questions in the PRD (MVP vendor, worker host). Do not start Phase 1 until the status is "Accepted".
