# Patchwire: Antigravity Kit

Drop-in instructions for building Patchwire (see `docs/PRD.md`) with Google Antigravity's multi-agent Manager.

## Setup (5 minutes)

1. Extract this zip into the root of your new Patchwire git repo (or extract it and `git init`).
2. Open the folder as an Antigravity workspace.
3. Rules load automatically from `.agent/rules/patchwire.md`. `GEMINI.md` is an identical copy for versions that read that file instead. Keep one if you prefer; delete the other to avoid duplicate loading.
4. In Antigravity settings: plans require review; terminal commands touching the database, secrets, or deploys require approval.

## Run a phase

1. Open **Manager view**, start a new conversation.
2. Paste the phase file, or send: `Read and execute prompts/phase-<n>-<name>.md`.
3. The Lead agent posts a Task List and Implementation Plan. **Read it before approving.** Check that each role owns different files.
4. Approve. Sub-agents work in parallel on their own branches.
5. Verify the exit gate in `docs/phase-reports/P<n>.md`, do the human checkpoint at the bottom of the prompt, merge, tag `phase-<n>-done`.
6. Optionally run `prompts/review-gate.md` in a fresh conversation for an independent review.

Run phases in order, one at a time.

## Phases

| # | Prompt | Goal |
| --- | --- | --- |
| 0 | [Bootstrap, ADRs, decisions](prompts/phase-0-bootstrap-adrs.md) | Repo skeleton, CI, and the decision records the PRD says must be approved before code. No feature code. |
| 1 | [Data, tenancy, and auth](prompts/phase-1-data-tenancy-auth.md) | The full schema, RLS, roles, queue, and custom email-OTP auth. Everything later depends on tenant isolation being provably correct. |
| 2 | [Spec Watcher and diff (M1)](prompts/phase-2-spec-watcher.md) | Detect vendor changes within 1 hour and classify them correctly for the MVP vendor. |
| 3 | [GitHub App and Scanner (M2)](prompts/phase-3-github-app-scanner.md) | Install flow, webhooks, and an AST scanner that finds exactly the call sites a change affects. |
| 4 | [Patch Engine, verification, and PR creation (M3)](prompts/phase-4-patch-engine-pr.md) | Turn located call sites into a verified patch and a PR. This phase is the product's core, so it has the most reviewers. |
| 5 | [Dashboard and outcome capture (M4)](prompts/phase-5-dashboard-outcomes.md) | Customers can see repos, changes, and PRs, and every PR outcome is recorded for evals and the north-star metric. |
| 6 | [Hardening and launch readiness](prompts/phase-6-hardening-launch.md) | Make it safe and measurable to run for design partners and then paying customers. |

## Other prompts

- `prompts/review-gate.md`: independent security and QA review of a finished phase.
- `prompts/fix-loop.md`: turn review findings or your notes into test-first fixes.
- `prompts/blocked-or-ambiguous.md`: force an agent to list ambiguities instead of guessing.

## Files

- `.agent/rules/patchwire.md`, `GEMINI.md`: global rules every agent inherits (stack lock, tenancy, security, multi-agent protocol).
- `docs/PRD.md`: source of truth.
- `docs/prd-gaps.md`: gaps in the PRD already handled by the prompts.
- `docs/open-questions.md`: where agents park questions; answer them here.
- `docs/adr/`, `docs/phase-reports/`, `docs/security/`: filled by agents.

## Decisions only you can make

- MVP vendor and worker host (Phase 0 ADRs recommend; you approve).
- Creating the real GitHub App and adding production secrets (agents never handle them).
- Labeling `docs/m1-review-sheet.md` in Phase 2 and running real design-partner PRs after Phase 5.
