# Phase 2: Spec Watcher and diff (M1)

> Run in Antigravity Manager view. Either paste this whole file, or send: `Read and execute prompts/phase-2-spec-watcher.md`.
> Prerequisites: `.agent/rules/patchwire.md` is loaded, `docs/PRD.md` exists, and the previous phase is tagged `phase-1-done`.

**Goal:** Detect vendor changes within 1 hour and classify them correctly for the MVP vendor.
**Agents:** Lead, Backend Engineer (watcher), Data Engineer, QA/Test Engineer, Security Reviewer.

---

You are the LEAD AGENT for Phase 2 of Patchwire, Milestone M1 (FR1, FR2). Read docs/PRD.md (Architecture, Vendors/specs/changes tables, Scheduled and queued work, Risks) and the Global Rules. The accepted MVP vendor is in docs/adr/ADR-001 and the diff location in ADR-005. Spawn the agents, publish the plan, wait for approval.

AGENTS
- Backend Engineer A, "Watcher" (owns supabase/functions/spec-watch and its pg_cron schedule):
  1. Edge Function spec-watch: fetch the vendor spec with conditional requests (etag), compute content_hash, store a versioned snapshot in Supabase Storage and a row in noesis_patchwire_spec_snapshots (unique on vendor_id + content_hash), update last_polled_at and etag.
  2. pg_cron + pg_net schedule that calls it every poll_interval_min per vendor. The PRD target is detection within 1 hour of publication, so set the MVP vendor's poll interval to 30 minutes and note why in the report.
  3. Retry and failure handling; a failed poll must never lose a snapshot or create duplicate changes.
- Backend Engineer B, "Differ" (owns the semantic diff module, location per ADR-005): classify differences between two snapshots into breaking, deprecation, additive, and write rows to noesis_patchwire_changes with method, path, operation_id, and structured detail JSON. Cover at least: removed endpoint or operation, removed or renamed parameter, new required parameter, changed type or format, narrowed or removed enum value, removed or newly required response field, deprecated flags. Every classification must carry a machine-readable reason in detail so humans can audit it.
- Backend Engineer A also adds a second signal for the risk "behavior changes absent from the OpenAPI spec": a changelog fetcher for the vendor's changelog_url that records new entries as changes with kind and a changelog link in detail (best effort, mark confidence in detail).
- Data Engineer: seed the vendors row for the MVP vendor; add the fan-out function that, on a new breaking change, enqueues one scan_repo job per enabled repo using that vendor on noesis_patchwire_jobs, idempotent on (repo, change). It must work (and enqueue nothing) while no repos exist.
- Backend Engineer A also exposes GET /v1/vendors and GET /v1/vendors/:slug/changes (filter by kind and since) with the viewer role.
- QA/Test Engineer: build fixtures from THREE real historical spec versions of the MVP vendor. Unit-test the differ against hand-built minimal specs for every classification rule. Test idempotency (same spec twice produces no new change), etag handling, and failed-poll recovery. Produce docs/m1-review-sheet.md: a table of every detected change between the three versions with a column for a human verdict (correct, wrong class, false positive, missed).
- Security Reviewer: review SSRF risk on vendor URLs, size and time limits on fetched specs, parsing of untrusted YAML/JSON, and that no customer data is touched by global tables.

EXIT GATE
- Diff of the 3 historical versions is produced and the review sheet is ready for human labeling. Target: the human agrees with the classification on the sheet. Report agreement percentage once the human fills it in.
- Detection path works end to end locally: new snapshot, changes written, fan-out runs.
- All tests pass in CI. Finish with docs/phase-reports/P2.md.

---

## Human checkpoint (agents: when you reach this point, STOP, report, and wait. Do not start the next phase.)

Fill in `m1-review-sheet.md`. Send mismatches back to the Lead as a follow-up task in the same conversation.
