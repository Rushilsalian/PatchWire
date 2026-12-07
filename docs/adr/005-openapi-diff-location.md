# ADR-005: OpenAPI Semantic Diff Execution Location

- **Status:** Accepted (2026-12-07)
- **Date:** 2026-12-07
- **Owner:** Architect (Phase 0)

## Context & Need

`docs/PRD.md` describes the Spec Watcher pipeline across two sections:
- **Architecture table:** `Spec Watcher | Cron fetch, snapshot, diff | pg_cron + Edge Function (TS), Supabase Postgres`
- **Open infra decision:** notes that scheduling, queues, and spec diffing were initially envisioned inside Supabase (Edge Functions), while clone-and-test jobs run in a Node.js worker container.

However, `docs/prd-gaps.md` item 5 explicitly flags an architectural risk to evaluate before Phase 2 implementation:

> "5. **OpenAPI diff location.** Edge Functions run on Deno with limits; ADR-005 decides where the differ lives."

Specifically, real-world vendor OpenAPI specs—especially **Stripe** (`spec3.json` in `stripe/openapi`, recommended in ADR-001)—are multi-megabyte JSON documents containing thousands of paths, operations, nested schemas, and `$ref` pointers. Parsing, validating, resolving `$ref` graphs, and computing deep structural semantic diffs across two snapshots imposes substantial CPU and heap memory demands.

Supabase Edge Functions (Deno Deploy / Supabase Edge Runtime) enforce strict per-invocation constraints:
- **Memory ceiling:** ~150–256 MB per isolate (varies by tier/runtime), where deserializing two multi-megabyte JSON specs plus building dereferenced AST/object graphs in V8/Deno can trigger out-of-memory (OOM) isolate crashes.
- **CPU execution time limit:** ~2 seconds of active CPU time per request (even though wall-clock timeout is longer for I/O), which deep recursive JSON schema diffing and `$ref` cycle detection on large OpenAPI specs can easily exceed.
- **Bundle & ecosystem compatibility:** Deno Edge Functions have bundle size limits (e.g., ~10–20 MB) and partial Node/npm compatibility quirks with OpenAPI parser/validator packages (`fs`/buffer/stream assumptions).

## Recommendation

**Split the Spec Watcher into a thin Supabase Edge Function + Node.js worker (`apps/worker`) differ:**

1. **`spec-watch` Supabase Edge Function (Deno, triggered by `pg_cron` via `pg_net`):**
   - Reads due vendors from `noesis_patchwire_vendors`.
   - Performs lightweight conditional HTTP `GET` (`If-None-Match` using stored `etag`).
   - On `304 Not Modified`, updates `last_polled_at` and exits immediately.
   - On `200 OK`, streams/hashes the payload (`content_hash`), checks `(vendor_id, content_hash)` uniqueness, stores the raw snapshot in Supabase Storage (`storage_path`), inserts a `noesis_patchwire_spec_snapshots` row, and enqueues a `diff_spec` job (`{ vendorId, fromSnapshotId, toSnapshotId }`) onto `pgmq` (`noesis_patchwire_jobs`).
2. **`diff_spec` job handler in `apps/worker` (Node.js):**
   - Dequeues `diff_spec` from `pgmq` using `noesis_worker`.
   - Downloads the two snapshots from Supabase Storage, runs `@readme/openapi-parser` + the semantic OpenAPI 3.x comparator (ADR-003), and writes classified rows (`breaking`, `deprecation`, `additive`) into `noesis_patchwire_changes`.
   - Enqueues idempotent `scan_repo` jobs `(repo, change)` for installed repos matching that vendor.

## Alternatives Considered

### Option A: Run Both Fetch and Semantic Diff Inside the `spec-watch` Edge Function
- **Pros:** Matches the literal initial wording in the PRD Architecture table; zero dependency on `apps/worker` for M1 (Spec Watcher).
- **Cons:**
  - High risk of OOM crashes or CPU-time termination on Stripe `spec3.json` (which exceeds several MB raw and expands dramatically when `$ref` nodes are dereferenced).
  - Would force brittle streaming/partial-JSON workarounds in Deno or restrict vendor support to tiny specs.
  - Cannot fall back to `oasdiff` or heavy Node libraries if edge cases arise.

### Option B: Move Even Cron Polling/Fetching Out of Supabase Edge Functions Into `apps/worker`
- **Pros:** Everything for Spec Watcher lives in one Node codebase.
- **Cons:**
  - Loses the PRD-locked `pg_cron + pg_net -> Edge Function` scheduling path and duplicates cron/scheduler state inside the worker process.
  - Ties lightweight ETag polling availability to worker scaling/deployments.

## Trade-offs

- **M1 dependency on `apps/worker`:** Running the differ in `apps/worker` means Phase 2 (M1) needs the minimal Node.js `pgmq` consumer loop in `apps/worker` (not just an Edge Function), slightly shifting when the worker job runner is stood up. (Note: the worker host ADR-002 still covers production deployment, while local/CI M1 tests run `apps/worker` directly in Node.)
- **Extra queue hop (`diff_spec`):** Adds one `pgmq` message between snapshot detection and change recording (~seconds of latency), which is negligible against the 1-hour detection latency SLA (especially with a 30-minute poll interval per `docs/prd-gaps.md` item 2) and improves durability/retryability (`NFR1`).
- **Two runtimes for Spec Watcher:** Edge Function handles HTTP conditional fetch + snapshot persistence; Node worker handles parsing + semantic diffing. Both share database contracts via `noesis_patchwire_*` tables and `pgmq` payloads.

## Cost of Leaving

Low:
- Implement the semantic OpenAPI differ as a pure TypeScript module with no Node-only filesystem dependencies (accepting parsed JSON/YAML strings or streams).
- If Supabase Edge Function CPU/memory limits expand substantially or if Patchwire later wants edge-native diffing for small specs, the pure-TS differ module can be imported into `supabase/functions/` and invoked directly without changing `noesis_patchwire_spec_snapshots`, `noesis_patchwire_changes`, or downstream `scan_repo` jobs.
- Conversely, if the custom TS differ needs to be replaced by `oasdiff` CLI (ADR-003), keeping diff execution in `apps/worker` makes that swap trivial.
