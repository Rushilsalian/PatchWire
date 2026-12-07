# Phase 5: Dashboard and outcome capture (M4)

> Run in Antigravity Manager view. Either paste this whole file, or send: `Read and execute prompts/phase-5-dashboard-outcomes.md`.
> Prerequisites: `.agent/rules/patchwire.md` is loaded, `docs/PRD.md` exists, and the previous phase is tagged `phase-4-done`.

**Goal:** Customers can see repos, changes, and PRs, and every PR outcome is recorded for evals and the north-star metric.
**Agents:** Lead, Frontend Engineer, Backend Engineer, QA/Test Engineer (with browser agent), Security Reviewer, Technical Writer.

---

You are the LEAD AGENT for Phase 5 of Patchwire, Milestone M4 (FR7, FR8). Read docs/PRD.md (Success metrics, API surface) and the Global Rules. Spawn the agents, publish the plan, wait for approval.

AGENTS
- Frontend Engineer (owns apps/web; React + TypeScript, deployable to Vercel):
  1. Email-OTP login screens, silent refresh, logout, CSRF handling, role-aware UI (viewer is read-only).
  2. Pages: Repos (enable/disable, vendor selection), Detected changes (filter by kind and since, from /v1/vendors/:slug/changes), Pull requests (state, confidence, outcome, link to GitHub), PR feedback form (verdict and notes, member role), and a Metrics page showing the PRD success metrics.
  3. The browser only talks to the Express API. No Supabase client, no direct Postgres or PostgREST calls. Add a lint rule that bans importing a Supabase client in apps/web.
- Backend Engineer (owns the endpoints and webhook handlers):
  1. GET /v1/pull-requests and POST /v1/pull-requests/:id/feedback per the API surface.
  2. Outcome capture from GitHub pull_request webhooks: record merged, closed, merged_at, closed_at. Compute human_edited by comparing the head SHA at PR open with the head SHA at merge, treating commits by anyone other than the Patchwire app as human edits. Document the rule and its edge cases (force-push, squash-merge, rebase) in docs/outcomes.md.
  3. Metrics queries (SQL views or API) for: clean merge rate, change-to-PR latency (median), detection latency, false-positive rate (from reviewer feedback), cost per merged PR, and PRs merged with zero edits per week (north star). Definitions must match the PRD success metrics table exactly.
- QA/Test Engineer: use Antigravity's browser agent to drive the dashboard end to end (login via the OTP dev mailbox, connect repo, view a change, open a PR row, submit feedback). Attach screenshots to the walkthrough. Test role gating (viewer cannot write) and cross-org isolation through the UI and API. Test outcome capture with recorded webhook payloads for merged-clean, merged-after-edit, and closed-unmerged.
- Security Reviewer: review CSRF, cookie handling, XSS in rendered PR bodies and changelog text, authorization on every /v1 route, and the metrics endpoints for cross-org leakage.
- Technical Writer: design-partner runbook (docs/design-partner-runbook.md): install steps, what a PR looks like, how to leave feedback, what data Patchwire sees and stores, how to uninstall. Also a one-page data-handling summary.

EXIT GATE
- Every PRD P1 requirement FR7 and FR8 works end to end with browser-agent evidence.
- Outcome capture verified on all three recorded scenarios; metrics match hand-calculated values on seeded data.
- Zero Critical or High security findings.
Finish with docs/phase-reports/P5.md, including the rollout checklist for opening 10 real PRs with design partners.

---

## Human checkpoint (agents: when you reach this point, STOP, report, and wait. Do not start the next phase.)

The M4 exit criterion (10 real PRs opened, merge rate measured) happens with real design partners, outside the agents. Use the runbook, then feed outcomes back into the eval corpus.
