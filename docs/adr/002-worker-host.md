# ADR-002: Worker Host for Clone-and-Test Jobs

## Status

**Accepted** (2026-12-07 — **Fly.io (Fly Machines)** approved as the worker host; tracked in [docs/open-questions.md](../open-questions.md)).

## Context & Need

Per [docs/PRD.md](../PRD.md) (*Tech stack constraints*), scheduling (`pg_cron`), job queuing (`pgmq`), and spec polling (`pg_net` + Edge Functions) run inside Supabase. However, Patchwire's clone-and-test pipeline (`apps/worker` — shallow `git clone`, `ts-morph` AST scan, LLM patch application, and sandboxed `tsc` + test verification) exceeds Supabase Edge Function execution limits and requires:

1. **`git` availability** and a Node.js + TypeScript toolchain provisioned via Cloud Native Buildpacks / Nixpacks (no local Docker or `Dockerfile` required).
2. **Strong container/VM isolation** when executing untrusted customer repositories and test suites (PRD *Non-Negotiable #4* and *Risks*).
3. **Per-job egress control** to enforce ADR-004's two-step verification (restricted npm registry proxy during dependency install, then 100% network egress disabled during `tsc` and tests).
4. **Ephemeral disks** per job so cloned repositories, `node_modules`, and temporary build artifacts are destroyed after each run with zero cross-tenant residue.
5. **Bursty cost efficiency** aligned with the PRD unit-economics target of under **$1.50 total model + compute cost per merged PR**.

The PRD lists **Fly.io**, **Railway**, and **Render** as the three candidate Node-capable container hosts and leaves the final choice as an open question requiring an ADR.

## Recommendation

We recommend **Fly.io (Fly Machines)** as the host for `apps/worker` clone-and-test jobs, while keeping the final selection open for human approval.

Specifically:
- Run a lightweight, always-on or scaled **worker orchestrator** (polling `pgmq`, minting single-repo GitHub installation tokens, and calling Anthropic via `packages/llm`) separately from ephemeral **sandbox Fly Machines** spawned per verification job (`auto_destroy: true`) via the Fly Machines REST API.
- Each ephemeral sandbox Machine runs inside its own **Firecracker microVM** with a dedicated Linux guest kernel, Node 24 + `git` + `npm`/`pnpm`/`yarn` built via Fly's remote Nixpacks/Buildpack builder (zero Dockerfiles or local Docker daemon), zero injected secrets, and full Linux network-namespace / `nftables` control for ADR-004's two-step egress cutoff.
- Per-second billing (`auto_destroy: true` on exit) avoids paying for idle sandbox capacity during quiet periods between vendor spec releases.

## Alternatives Considered

| Criterion | Fly.io (Fly Machines) — *Recommended* | Railway | Render |
| --- | --- | --- | --- |
| **1. `git` availability (no Docker)** | Full support via Nixpacks / Cloud Native Buildpacks on Fly remote builders (`git`, Node 24, package managers). | Full support via Nixpacks / Railpack buildpacks. | Full support via native Node/apt buildpacks. |
| **2. Container isolation** | **Firecracker microVM** (dedicated guest kernel per Machine; strong hypervisor boundary against kernel/container escapes). | **Shared-kernel OCI containers** (weaker isolation when running untrusted third-party test suites). | **Shared-kernel OCI containers** (multi-tenant runtime; weaker isolation boundary for untrusted code). |
| **3. Per-job egress control** | **High:** dedicated VM kernel allows `iptables`/`nftables` or Linux network namespaces inside the Machine to allow Step 1 registry proxy and drop all egress for Step 2, plus Fly private networking controls. | **Limited:** no root `CAP_NET_ADMIN` / custom Linux network namespaces in standard services; enforcing Step 2 zero-egress requires awkward external proxies or DinD workarounds. | **Limited:** standard Background Workers lack `CAP_NET_ADMIN` / netns manipulation for per-step in-container egress cutoffs. |
| **4. Ephemeral disks** | **Native per-job ephemerality:** rootfs and NVMe scratch exist only for the Machine's lifetime and are destroyed automatically when `auto_destroy: true` completes. | **Service-level container disk:** designed for persistent/long-lived worker processes; sequential jobs in one container require manual directory scrubbing and risk cross-job leakage. | **Service-level ephemeral disk:** cleared on deploy/restart, not per job; sequential jobs on a long-lived worker share host PID/tmp space unless manually scrubbed. |
| **5. Cost (bursty jobs)** | **Per-second billing** only while a Machine is running; `$0` compute when idle/destroyed. Well suited for spiky spec-change fan-outs within the `< $1.50/PR` budget. | **Usage-based (per-minute/second vCPU + RAM + egress)** for running services; less granular for ephemeral per-job spawn/destroy lifecycles. | **Fixed monthly / instance-hour tiers** per Background Worker instance; paying 24/7 for idle capacity unless manually scaling services via API. |

### Alternative Summaries
- **Railway:** Great developer UX for long-lived Express APIs or standard stateful services, but shared-kernel containers and lack of native per-job microVM teardown + network-namespace egress control make it a poorer fit for untrusted customer test execution.
- **Render:** Predictable managed background workers for trusted internal queues, but instance-based pricing and shared-kernel worker containers without per-job microVM isolation increase both idle cost and blast radius if untrusted customer tests attempt privilege escalation or lateral network access.

## Trade-offs

- **Cold-start and orchestration complexity (Fly Machines):** Spawning a fresh Firecracker Machine per job adds ~0.5–2 seconds of boot latency and requires idempotent Machine lifecycle management (reaping leaked/timed-out Machines via `ttl` / worker watchdog). However, 1–2s is negligible against the PRD's 5-minute p95 scan/verify budget (NFR2).
- **Platform-specific Machines API:** Using Fly Machines REST API for per-job ephemeral sandboxes introduces a small Fly-specific adapter in `apps/worker` (mitigated by hiding it behind a `SandboxRunner` interface). Note that all packaging uses Fly remote Nixpacks/Buildpacks (`fly.toml`) without any `Dockerfile` or Docker engine dependency.
- **Stronger security posture:** Dedicated Firecracker microVMs directly protect against container escapes and cross-tenant contamination—a core trust requirement before asking design partners to connect private TypeScript repositories.

## Cost of Leaving

Per [docs/PRD.md](../PRD.md), `apps/worker` remains standard **Node + TypeScript** (deployed via buildpacks/Nixpacks, no Docker). All `pgmq` job consumption, `ts-morph` AST scanning, and patch generation remain host-agnostic.

To leave Fly.io for Railway, Render, AWS ECS/Fargate, or Google Cloud Run Jobs:
1. Implement the `SandboxRunner` interface for the target host's microVM/job-spawn API (or OS-level Linux netns runner).
2. Update the worker deployment manifest (`fly.toml` / buildpack config).
3. Estimated migration effort: **1–2 engineering days**, with zero changes to Postgres schema, Edge Functions, API endpoints, or LLM modules.
