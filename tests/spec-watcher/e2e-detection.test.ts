import crypto, { randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import type { DiffSpecJobPayload, VendorChangesResponse, VendorListResponse, VendorRecord } from "@patchwire/shared";
import { createApp } from "../../apps/api/src/app.js";
import { signAccessToken } from "../../apps/api/src/auth/jwt.js";
import { InMemoryAuthStore } from "../../apps/api/src/auth/store.js";
import type { ApiConfig } from "../../apps/api/src/config.js";
import { InMemoryVendorStore } from "../../apps/api/src/routes/vendors.js";
import { InMemoryDiffSpecStore, processDiffSpecJob } from "../../apps/worker/src/index.js";
import { handleSpecWatchRequest, type SpecWatchDeps } from "../../supabase/functions/spec-watch/handler.js";
import { BASE_MINIMAL_SPEC, NEXT_MINIMAL_SPEC } from "../fixtures/minimal-specs.js";

function makeTestApiConfig(): ApiConfig {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  return {
    nodeEnv: "test",
    apiPort: 3001,
    webOrigin: "https://app.patchwire.test",
    databaseUrl: "postgresql://noesis_app:test@localhost:5432/postgres",
    otpPepper: "e2e-test-pepper-0123456789abcdef",
    jwtPrivateKey: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    jwtPublicKey: publicKey.export({ type: "spki", format: "pem" }).toString(),
    smtp: {
      host: "smtp.example.com",
      port: 587,
      user: "user",
      pass: "pass",
      from: "no-reply@example.com"
    }
  };
}

describe("Phase 2 End-to-End Detection Path & Vendor API", () => {
  it("runs spec-watch -> snapshot -> diff_spec -> idempotent fan-out -> /v1/vendors API", async () => {
    const vendor: VendorRecord = {
      id: randomUUID(),
      slug: "stripe",
      name: "Stripe",
      specUrl: "https://raw.githubusercontent.com/stripe/openapi/master/latest/openapi.spec3.json",
      changelogUrl: null,
      specFormat: "openapi",
      pollIntervalMin: 30,
      etag: null,
      lastPolledAt: null
    };

    const rawSpecs = new Map<string, string>();
    const diffStore = new InMemoryDiffSpecStore();
    const vendorStore = new InMemoryVendorStore();
    vendorStore.addVendor(vendor);

    const diffQueue: DiffSpecJobPayload[] = [];
    const orderedSnapshots: Array<{ id: string; contentHash: string }> = [];

    let currentSpecText = JSON.stringify(BASE_MINIMAL_SPEC);
    let currentEtag = '"v1"';

    const watcherDeps: SpecWatchDeps = {
      cronSecret: "secret-1234567890123456",
      resolveHostIps: async () => ["185.199.108.133"],
      fetchImpl: async () =>
        new Response(currentSpecText, {
          status: 200,
          headers: { etag: currentEtag, "content-type": "application/json" }
        }),
      listDueVendors: async () => [vendor],
      getLatestSnapshot: async () => orderedSnapshots[orderedSnapshots.length - 1] ?? null,
      findSnapshotByHash: async (_vid, hash) => {
        const hit = orderedSnapshots.find((s) => s.contentHash === hash);
        return hit ? { id: hit.id } : null;
      },
      uploadSnapshot: async (storagePath, body) => {
        rawSpecs.set(storagePath, new TextDecoder().decode(body));
      },
      insertSnapshot: async (input) => {
        const id = randomUUID();
        orderedSnapshots.push({ id, contentHash: input.contentHash });
        const snap = {
          id,
          vendorId: input.vendorId,
          versionLabel: input.versionLabel,
          contentHash: input.contentHash,
          storagePath: input.storagePath,
          fetchedAt: input.fetchedAt.toISOString()
        };
        diffStore.addSnapshot(snap, rawSpecs.get(input.storagePath) ?? "");
        vendorStore.addSnapshot(snap);
        return { id, inserted: true };
      },
      updateVendorPollState: async (input) => {
        if (input.etag !== undefined) {
          (vendor as { etag: string | null }).etag = input.etag;
        }
        (vendor as { lastPolledAt: string | null }).lastPolledAt = input.lastPolledAt.toISOString();
      },
      enqueueDiffSpecJob: async (payload) => {
        diffQueue.push(payload);
      },
      insertChangelogChange: async () => ({ inserted: false })
    };

    // 1. Poll v1 baseline (no repos exist yet; baseline records 0 diff changes)
    await handleSpecWatchRequest(
      new Request("https://edge.local/spec-watch", {
        method: "POST",
        headers: { "x-patchwire-cron-secret": "secret-1234567890123456" }
      }),
      watcherDeps
    );
    expect(diffQueue).toHaveLength(1);
    const baselineOutcome = await processDiffSpecJob(diffStore, diffQueue.shift() as DiffSpecJobPayload);
    expect(baselineOutcome.baselineOnly).toBe(true);
    expect(baselineOutcome.scansEnqueued).toBe(0);

    // 2. Poll v2 with 0 repos connected -> changes detected, 0 scans enqueued (safe)
    currentSpecText = JSON.stringify(NEXT_MINIMAL_SPEC);
    currentEtag = '"v2"';
    await handleSpecWatchRequest(
      new Request("https://edge.local/spec-watch", {
        method: "POST",
        headers: { "x-patchwire-cron-secret": "secret-1234567890123456" }
      }),
      watcherDeps
    );
    expect(diffQueue).toHaveLength(1);
    const secondJob = diffQueue.shift() as DiffSpecJobPayload;
    const noRepoOutcome = await processDiffSpecJob(diffStore, secondJob);
    expect(noRepoOutcome.newlyInserted).toBeGreaterThan(0);
    expect(noRepoOutcome.scansEnqueued).toBe(0);

    // 3. Connect 1 enabled repo and 1 disabled repo, verify fan-out idempotency on (repo, change)
    const enabledRepoId = randomUUID();
    const disabledRepoId = randomUUID();
    diffStore.addRepoLink({
      orgId: "org-1",
      repoId: enabledRepoId,
      vendorId: vendor.id,
      enabled: true,
      installationActive: true
    });
    diffStore.addRepoLink({
      orgId: "org-1",
      repoId: disabledRepoId,
      vendorId: vendor.id,
      enabled: false,
      installationActive: true
    });

    const breakingChanges = diffStore.changes.filter((c) => c.kind === "breaking");
    expect(breakingChanges.length).toBeGreaterThan(0);

    let firstFanoutCount = 0;
    for (const bc of breakingChanges) {
      firstFanoutCount += await diffStore.fanoutBreakingChange(bc.id);
    }
    expect(firstFanoutCount).toBe(breakingChanges.length);
    expect(diffStore.scanJobs.every((j) => j.repoId === enabledRepoId)).toBe(true);

    // Re-running fan-out for the same (repo, change) must enqueue 0 duplicates
    let duplicateFanoutCount = 0;
    for (const bc of breakingChanges) {
      duplicateFanoutCount += await diffStore.fanoutBreakingChange(bc.id);
    }
    expect(duplicateFanoutCount).toBe(0);

    // 4. Mirror persisted changes into VendorStore and verify /v1/vendors API
    for (const c of diffStore.changes) {
      vendorStore.addChange(c);
    }

    const config = makeTestApiConfig();
    const authStore = new InMemoryAuthStore();
    const seeded = authStore.seedUser({ email: "viewer-e2e@example.com", role: "viewer" });
    const otp = await authStore.createOtp({
      email: seeded.user.email,
      codeHash: "b".repeat(64),
      ip: "127.0.0.1",
      expiresAt: new Date(Date.now() + 600_000)
    });
    const login = await authStore.consumeOtpAndLogin({
      otpId: otp.otpId,
      email: seeded.user.email,
      refreshHash: "c".repeat(64),
      refreshExpiresAt: new Date(Date.now() + 86_400_000),
      userAgent: "vitest",
      ip: "127.0.0.1"
    });
    if (!login) throw new Error("Failed login");
    const jwt = await signAccessToken(
      { sub: login.user.id, org: login.org.id, role: "viewer", sid: login.sessionId },
      config.jwtPrivateKey
    );

    const app = createApp({
      config,
      authStore,
      vendorStore,
      mailer: { sendMail: async () => undefined }
    });
    const server: Server = createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      const vendorsRes = await fetch(`${baseUrl}/v1/vendors`, {
        headers: { authorization: `Bearer ${jwt.token}` }
      });
      expect(vendorsRes.status).toBe(200);
      const vendorsBody = (await vendorsRes.json()) as VendorListResponse;
      expect(vendorsBody.vendors[0]?.slug).toBe("stripe");
      expect(vendorsBody.vendors[0]?.latestSnapshot?.versionLabel).toBe("2.0.0");

      const changesRes = await fetch(`${baseUrl}/v1/vendors/stripe/changes?kind=breaking`, {
        headers: { authorization: `Bearer ${jwt.token}` }
      });
      expect(changesRes.status).toBe(200);
      const changesBody = (await changesRes.json()) as VendorChangesResponse;
      expect(changesBody.changes.length).toBe(breakingChanges.length);
      expect(changesBody.changes.every((c) => c.kind === "breaking")).toBe(true);
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    }
  });
});
