# Phase 3: GitHub App and Scanner (M2)

> Run in Antigravity Manager view. Either paste this whole file, or send: `Read and execute prompts/phase-3-github-app-scanner.md`.
> Prerequisites: `.agent/rules/patchwire.md` is loaded, `docs/PRD.md` exists, and the previous phase is tagged `phase-2-done`.

**Goal:** Install flow, webhooks, and an AST scanner that finds exactly the call sites a change affects.
**Agents:** Lead, Backend Engineer (GitHub service), Scanner Engineer, Sandbox/DevOps Engineer (worker), QA/Test Engineer, Security Reviewer.

---

You are the LEAD AGENT for Phase 3 of Patchwire, Milestone M2 (FR3, FR4, NFR2 groundwork). Read docs/PRD.md and the Global Rules. The worker host is decided in ADR-002. Spawn the agents, publish the plan, wait for approval.

AGENTS
- Backend Engineer, "GitHub service" (owns apps/api/src/github):
  1. GET /v1/github/install-url and POST /v1/github/install/callback (admin role), binding the installation to the org. Verify that the installing user belongs to the org and that the installation id cannot be bound to a second org.
  2. POST /webhooks/github with HMAC verification (constant-time), event dedupe by delivery id, handling installation, installation_repositories, and pull_request events. Reject unsigned or malformed events before any parsing.
  3. Octokit helper that mints a per-job installation token scoped to the single repository and the minimum permissions needed. Never persist tokens. Document the exact GitHub App permission list and justify each (read contents to clone; write contents only to push a non-default branch; pull requests write; metadata read).
  4. Repo sync into noesis_patchwire_installations and noesis_patchwire_repos; GET /v1/repos and PATCH /v1/repos/:id (enable/disable, choose vendors, admin role).
- Scanner Engineer (owns apps/worker/src/scanner, uses ts-morph):
  1. Vendor usage detection per repo writing noesis_patchwire_repo_vendors with detected_via (sdk_import, api_host, env_var, manual) and sdk_package.
  2. Call-site location for a given change: map the change's operation_id, path, and method to SDK method calls and raw HTTP calls (fetch, axios, got, SDK client methods, wrapper functions one level deep). Output a stable JSON schema for noesis_patchwire_scans.call_sites: file, line, column, symbol, matched_by, confidence, snippet range. Define and document the schema in packages/shared (via the Architect).
  3. Be conservative: a false call site means a false-positive PR (target under 10%). Prefer reporting "uncertain" with a flag over guessing.
- Sandbox/DevOps Engineer (owns apps/worker queue plumbing and Fly buildpack/worker config, no Docker):
  1. Worker that consumes scan_repo jobs from pgmq with visibility timeout, bounded retries, a dead-letter path, and idempotency on (repo, change). It connects as noesis_worker, scopes every query by org_id, and writes an audit row per cross-org job.
  2. Shallow clone using the per-job token, into a temp dir that is always cleaned up. Mark scans running/done/failed in noesis_patchwire_scans. On done, enqueue generate_fix only if call sites exist.
  3. GET /v1/scans/:id support (viewer role).
- QA/Test Engineer: three sample TypeScript repos in tests/fixtures (a direct SDK user, a raw-fetch user, and one with a wrapper layer), each with a hand-written expected-call-sites file. Include negative repos (same method names from an unrelated library; vendor mention only in comments or strings). Produce a precision/recall report. Add a synthetic 100k-LOC repo and a benchmark script for the NFR2 target (scan p95 under 5 minutes); record the baseline even if it misses.
- Security Reviewer: review webhook verification, replay, installation-to-org binding (confused deputy), token scope and lifetime, clone path traversal, symlink and submodule handling, and that cloned code never reaches logs.

EXIT GATE
- Correct call-site list on all 3 sample repos (report precision and recall; zero false positives on negative fixtures).
- Install, webhook, repo sync, and scan work end to end against a test GitHub App on a sandbox org.
- Benchmark baseline recorded. Security review has zero Critical or High findings open.
Finish with docs/phase-reports/P3.md.

---

## Human checkpoint (agents: when you reach this point, STOP, report, and wait. Do not start the next phase.)

Create the real GitHub App (private key, webhook secret) yourself and add secrets to the host. Agents must not handle production secrets.
