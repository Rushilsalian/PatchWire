# Phase 6: Hardening and launch readiness

> Run in Antigravity Manager view. Either paste this whole file, or send: `Read and execute prompts/phase-6-hardening-launch.md`.
> Prerequisites: `.agent/rules/patchwire.md` is loaded, `docs/PRD.md` exists, and the previous phase is tagged `phase-5-done`.

**Goal:** Make it safe and measurable to run for design partners and then paying customers.
**Agents:** Lead, Security Reviewer, QA/Test Engineer (performance), Sandbox/DevOps Engineer, Backend Engineer, Technical Writer.

---

You are the LEAD AGENT for Phase 6 of Patchwire: hardening and launch readiness. Read docs/PRD.md (NFR2, Business model, Success metrics, Risks) and all prior phase reports. Spawn the agents, publish the plan, wait for approval.

AGENTS
- Security Reviewer: full-system review using the phase reports and prior findings. Produce docs/security/launch-review.md covering tenancy, auth, GitHub App permissions, sandbox, LLM audit trail, secrets, and data retention. Verify that cloned repo contents and generated patches are deleted on a documented schedule. Re-run all earlier adversarial checks against the final code.
- QA/Test Engineer (performance and regression): run the NFR2 benchmark (scan p95 under 5 minutes on a 100k LOC repo); if it fails, profile and open optimization tasks for the Scanner owner. Make the RLS isolation suite, auth suite, sandbox egress test, and injection fixtures a required CI gate.
- Sandbox/DevOps Engineer: production deploy for apps/api and apps/worker on the host from ADR-002, Vercel for apps/web, Supabase production project with migrations, secrets management, health checks, structured logs without secrets or code, alerts on queue depth, dead-letter growth, failed polls, and cost per fix. Write a rollback and a restore runbook.
- Backend Engineer: plan gating per the pricing table (Free: 1 repo, 1 vendor, PRs always draft; Team: 10 repos, 5 vendors, ready-for-review PRs; Business: custom). Enforce server-side. Slack alerts for Team are in the pricing table but not in the requirements: scaffold behind a feature flag and list it as a question for the human, do not ship it silently. Add an audit-log export endpoint (admin) for the Business plan.
- Technical Writer: a public breaking-change tracker page for the MVP vendor fed by /v1/vendors/:slug/changes (read-only global data, no customer data), GitHub Marketplace listing draft (description, permissions justification, privacy and data-handling text), and operations runbook.

EXIT GATE
- Launch review has zero Critical or High open findings.
- Benchmark result recorded for NFR2; CI gates enforced.
- Production deploy runs a seeded end-to-end flow (spec change to PR) successfully.
- Plan limits enforced and tested.
Finish with docs/phase-reports/P6.md and a go/no-go summary against the PRD success metrics.

---

## Human checkpoint (agents: when you reach this point, STOP, report, and wait. Do not start the next phase.)

None. Review docs/phase-reports/P6.md and make the go/no-go call against the PRD success metrics.
