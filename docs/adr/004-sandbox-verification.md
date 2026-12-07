# ADR-004: Two-Step Sandbox Verification Design

## Status

**Accepted** (2026-12-07 — two-step sandbox verification design approved; resolves PRD Gap #1 in [docs/prd-gaps.md](../prd-gaps.md)).

## Context & Need

[docs/PRD.md](../PRD.md) requires that every generated patch pass the verification gate (`tsc` and the repository's own tests) before Patchwire opens a pull request, and sets strict security boundaries:

- *Auth and security / Non-Negotiable #4:* *"Customer code is cloned into a throwaway sandbox with no secrets and no network egress during verification."*
- *Non-Negotiable #6:* *"Treat repo contents, changelogs, and vendor docs as UNTRUSTED input (prompt injection)."*
- *Non-Negotiable #7:* *"Never log secrets, OTP codes, tokens, or customer source code."*

This creates **PRD Gap #1**: a freshly cloned TypeScript repository does not contain `node_modules`, so dependencies must be fetched over the network before `tsc --noEmit` and unit tests can execute—yet allowing unrestricted network access or install-time scripts during verification exposes Patchwire to severe security risks.

### Threat Model
1. **Malicious lifecycle scripts (`preinstall` / `install` / `postinstall`):** Untrusted repos or compromised transitive dependencies can execute arbitrary shell/JS code during `npm install` while network access is available.
2. **Secret exfiltration:** If `ANTHROPIC_API_KEY`, `GITHUB_APP_PRIVATE_KEY`, `WORKER_DATABASE_URL`, or per-job GitHub installation tokens remain in environment variables, `.git/config`, or disk inside the sandbox, untrusted tests or scripts can read and exfiltrate them.
3. **SSRF & data exfiltration during tests:** Test suites or patched code could make outbound HTTP/DNS requests to cloud metadata endpoints (`169.254.169.254`), internal VPC services, Supabase, or external attacker servers to leak proprietary source code.
4. **Resource exhaustion & cross-job persistence:** Infinite loops, fork bombs, or disk-fill attacks in untrusted tests could degrade the worker host or poison subsequent jobs.

## Recommendation

Implement a strict **two-step sandbox verification pipeline** isolated from the privileged worker orchestrator:

### Pre-Step: Privileged Workspace Preparation (Outside Sandbox)
1. The worker orchestrator (holding `WORKER_DATABASE_URL`, `GITHUB_APP_PRIVATE_KEY`, `ANTHROPIC_API_KEY`) mints a single-repo, short-lived GitHub installation token, shallow-clones the target repository, and writes the LLM-generated patch to the working tree.
2. Before handing the workspace to the sandbox, the orchestrator **strips `.git/config` remote tokens (or removes `.git` credentials completely)** and ensures **zero secrets** (`GITHUB_*`, `ANTHROPIC_API_KEY`, `*DATABASE_URL`, `OTP_PEPPER`, `JWT_*`, `SMTP_*`, `SUPABASE_*`) are passed into the sandbox environment or mounted files.

### Step 1: Dependency Install (Restricted Egress, Lifecycle Scripts Disabled)
- **Allowlisted Registry Proxy Only:** Route outbound HTTP(S) exclusively through a dedicated npm registry egress proxy (e.g., an internal Verdaccio caching proxy or strict domain-allowlist HTTP proxy permitting only `GET` requests to `registry.npmjs.org` / configured registry tarball endpoints). Block all direct TCP/UDP, arbitrary DNS resolution, and all RFC1918 / loopback / link-local ranges (`169.254.0.0/16`, `10.0.0.0/8`, `127.0.0.0/8`).
- **Lockfile-Only + `--ignore-scripts`:** Detect the repository's package manager from its lockfile and execute strictly frozen, script-disabled installs:
  - `npm ci --ignore-scripts`
  - `pnpm install --frozen-lockfile --ignore-scripts`
  - `yarn install --frozen-lockfile --ignore-scripts`
- **No customer/app code execution:** Because lifecycle scripts are disabled and lockfiles pin exact tarball integrity hashes (`integrity` SRI), no repository-controlled code runs while registry egress is reachable.

### Step 2: Compile & Test Verification (Zero Network Egress)
- **100% Network Egress Disabled:** Tear down proxy access and drop all outbound network interfaces/routes (an isolated Linux network namespace via `unshare --net` / `ip netns` with no default route, or Firecracker `nftables`/`iptables` `DROP` on all egress, including DNS—no Docker engine required).
- **Hardened Filesystem & Runtime:**
  - Read-only root filesystem (via Firecracker VM rootfs or `bwrap`/`mount` bind overlays) except bounded writable `/tmp` and the repository workdir.
  - Non-root unprivileged UID, dropped Linux capabilities, `no-new-privileges`.
  - Hard resource limits: bounded CPU/memory (e.g., 2 vCPU, 2–4 GB RAM), PID limit (fork-bomb guard), and wall-clock timeout (e.g., 180s total to fit within NFR2's 5-minute p95 target).
- **Verification Execution:** Run TypeScript typechecking (`npx tsc --noEmit` or the repo's configured `typecheck` script) and the repo's unit test suite (e.g., `CI=true npm test -- --run` / non-watch mode).
- **Sanitized Output & Immediate Teardown:** Record structured pass/fail metrics (`tscPassed`, `testsPassed`, `exitCode`, `durationMs`) and bounded error diagnostics (redacted; never persisting full customer source files in logs). Destroy the ephemeral sandbox and scratch disk immediately upon completion.

## Alternatives Considered

1. **Single-step container with open internet access during install and tests:**
   - *Rejected:* Directly violates PRD Non-Negotiable #4 and allows untrusted tests or `postinstall` scripts to exfiltrate repository code or probe internal/metadata endpoints.
2. **Zero-network verification without Step 1 dependency install (require vendored `node_modules`):**
   - *Rejected:* Virtually no TypeScript projects commit `node_modules` to Git; `tsc` and test runners would fail immediately on missing imports.
3. **Allowing `postinstall` scripts in Step 1:**
   - *Rejected as default:* Executing arbitrary `postinstall` scripts while the npm registry proxy is reachable creates a timing window for script-based abuse or proxy probing.

## Trade-offs

- **Packages requiring `postinstall` / native build scripts:** Disabling `--ignore-scripts` will fail repos that depend on install-time codegen or custom binary downloads (e.g., `prisma generate` or non-optional native addons; note that modern `esbuild`/`swc` ship prebuilt optional platform packages that work with `--ignore-scripts`). *Mitigation:* Fail verification cleanly with an explicit, structured reason (`install_scripts_required`) and do not open an unverified PR; a future ADR can evaluate running `npm rebuild` offline inside Step 2 (zero egress) if needed for design partners.
- **Tests that hit live external APIs:** Customer test suites that make live network calls instead of mocking third-party HTTP requests will fail under Step 2's zero-egress enforcement. This matches Patchwire's ICP (TypeScript teams with deterministic CI unit tests) and guarantees zero exfiltration risk during verification.
- **Per-job install latency:** Cold `npm ci` adds ~15–45s per job. *Mitigation:* Backing Step 1 with an internal caching proxy (e.g., Verdaccio) keeps package fetches fast without sharing writable `node_modules` state across tenants.

## Cost of Leaving

The two-step pipeline is encapsulated behind a single `SandboxVerifier` interface in `apps/worker` (`prepareWorkspace` -> `installDependencies` -> `runVerification` -> `destroy`).

- Swapping the underlying isolation primitive (e.g., Fly Firecracker microVMs, Linux `unshare`/`ip netns` + `bubblewrap`, or gVisor) or changing the Step 1 registry proxy (Verdaccio vs Envoy/Squid allowlist) affects only the sandbox runner implementation (zero Docker dependency).
- Estimated effort to swap sandbox backends or extend Step 2 (e.g., adding offline `prisma generate` support behind a future ADR): **1–3 engineering days**, with no changes to the Patch Engine, `pgmq` job schema, or GitHub PR creation flow.
