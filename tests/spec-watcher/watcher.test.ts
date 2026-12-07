import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { DiffSpecJobPayload, VendorRecord } from "@patchwire/shared";
import { parseChangelogEntries } from "../../supabase/functions/spec-watch/changelog.js";
import { handleSpecWatchRequest, type SpecWatchDeps } from "../../supabase/functions/spec-watch/handler.js";
import { assertSafeVendorUrl, safeFetchWithLimits } from "../../supabase/functions/spec-watch/ssrf.js";

function makeStripeVendor(overrides: Partial<VendorRecord> = {}): VendorRecord {
  return {
    id: "11111111-1111-4111-8111-111111111111",
    slug: "stripe",
    name: "Stripe",
    specUrl: "https://raw.githubusercontent.com/stripe/openapi/master/latest/openapi.spec3.json",
    changelogUrl: "https://github.com/stripe/openapi/releases.atom",
    specFormat: "openapi",
    pollIntervalMin: 30,
    etag: null,
    lastPolledAt: null,
    ...overrides
  };
}

describe("Phase 2 Spec Watcher (ETag, Idempotency, Failure Recovery, SSRF, Changelog)", () => {
  it("blocks unsafe protocols, private IPs, metadata endpoints, and unsafe redirects (SSRF)", async () => {
    expect(() => assertSafeVendorUrl("http://raw.githubusercontent.com/spec.json")).toThrow(/HTTPS/);
    expect(() => assertSafeVendorUrl("https://localhost/spec.json")).toThrow(/internal/);
    expect(() => assertSafeVendorUrl("https://localhost./spec.json")).toThrow(/internal/);
    expect(() => assertSafeVendorUrl("https://metadata.google.internal./computeMetadata")).toThrow(/internal/);
    expect(() => assertSafeVendorUrl("https://169.254.169.254/latest/meta-data")).toThrow(/IP literals/);
    expect(() => assertSafeVendorUrl("https://127.0.0.1:8443/spec.json")).toThrow(/port/);
    expect(() => assertSafeVendorUrl("https://user:pass@example.com/spec.json")).toThrow(/Credentials/);

    await expect(
      safeFetchWithLimits(
        "https://ipv6-loopback.example.com/spec.json",
        { method: "GET" },
        {
          maxBytes: 1024,
          timeoutMs: 1000,
          resolveHostIps: async () => ["0:0:0:0:0:0:0:1"]
        }
      )
    ).rejects.toThrow(/Blocked SSRF target IP/);

    await expect(
      safeFetchWithLimits(
        "https://ipv4-mapped.example.com/spec.json",
        { method: "GET" },
        {
          maxBytes: 1024,
          timeoutMs: 1000,
          resolveHostIps: async () => ["::ffff:127.0.0.1"]
        }
      )
    ).rejects.toThrow(/Blocked SSRF target IP/);

    await expect(
      safeFetchWithLimits(
        "https://evil-rebind.example.com/spec.json",
        { method: "GET" },
        {
          maxBytes: 1024,
          timeoutMs: 1000,
          resolveHostIps: async () => ["10.0.0.5"]
        }
      )
    ).rejects.toThrow(/Blocked SSRF target IP/);

    await expect(
      safeFetchWithLimits(
        "https://vendor.example.com/spec.json",
        { method: "GET" },
        {
          maxBytes: 1024,
          timeoutMs: 1000,
          resolveHostIps: async (host) =>
            host === "vendor.example.com" ? ["93.184.216.34"] : ["169.254.169.254"],
          fetchImpl: async () =>
            new Response(null, {
              status: 302,
              headers: { location: "https://internal.example.local/secret" }
            })
        }
      )
    ).rejects.toThrow(/internal/);

    await expect(
      safeFetchWithLimits(
        "https://vendor.example.com/huge.json",
        { method: "GET" },
        {
          maxBytes: 16,
          timeoutMs: 1000,
          resolveHostIps: async () => ["93.184.216.34"],
          fetchImpl: async () =>
            new Response("x".repeat(128), { status: 200 })
        }
      )
    ).rejects.toThrow(/maxBytes/);
  });

  it("handles ETag 304, content-hash idempotency, failed-poll recovery, and changelog signal", async () => {
    const vendor = makeStripeVendor();
    const snapshots: Array<{ id: string; contentHash: string; storagePath: string }> = [];
    const uploadedPaths: string[] = [];
    const enqueuedJobs: DiffSpecJobPayload[] = [];
    const changelogEntries: Array<{ kind: string; reason: string; entryId?: string | undefined }> = [];

    let specMode: "v1" | "304" | "fail_500" = "v1";
    const specPayload = JSON.stringify({ openapi: "3.0.3", info: { version: "v2603" }, paths: {} });
    const atomFeed = `<?xml version="1.0" encoding="UTF-8"?>
      <feed xmlns="http://www.w3.org/2005/Atom">
        <entry>
          <id>tag:github.com,2008:Repository/123/v2603</id>
          <title>v2603: Breaking change removed legacy token parameter</title>
          <updated>2026-12-01T20:03:23Z</updated>
          <link href="https://github.com/stripe/openapi/releases/tag/v2603" />
          <summary>Removed deprecated source parameter on /v1/charges</summary>
        </entry>
      </feed>`;

    const deps: SpecWatchDeps = {
      cronSecret: "cron-secret-value-0123456789",
      maxSpecBytes: 1024 * 1024,
      fetchTimeoutMs: 5000,
      resolveHostIps: async () => ["185.199.108.133"],
      fetchImpl: async (input, init) => {
        const url = String(input);
        if (url.includes("releases.atom")) {
          return new Response(atomFeed, { status: 200, headers: { "content-type": "application/atom+xml" } });
        }
        const headers = new Headers(init?.headers);
        if (specMode === "fail_500") {
          return new Response("Upstream error", { status: 500 });
        }
        if (specMode === "304" && headers.get("if-none-match") === '"etag-v1"') {
          return new Response(null, { status: 304 });
        }
        return new Response(specPayload, {
          status: 200,
          headers: { etag: '"etag-v1"', "content-type": "text/html" }
        });
      },
      listDueVendors: async () => [vendor],
      getLatestSnapshot: async () => {
        const last = snapshots[snapshots.length - 1];
        return last ? { id: last.id, contentHash: last.contentHash } : null;
      },
      findSnapshotByHash: async (_vendorId, hash) => {
        const found = snapshots.find((s) => s.contentHash === hash);
        return found ? { id: found.id } : null;
      },
      uploadSnapshot: async (storagePath, _content, contentType) => {
        expect(contentType).toBe("application/json");
        uploadedPaths.push(storagePath);
      },
      insertSnapshot: async (input) => {
        const existing = snapshots.find((s) => s.contentHash === input.contentHash);
        if (existing) return { id: existing.id, inserted: false };
        const id = randomUUID();
        snapshots.push({ id, contentHash: input.contentHash, storagePath: input.storagePath });
        return { id, inserted: true };
      },
      updateVendorPollState: async (input) => {
        if (input.etag !== undefined) {
          (vendor as { etag: string | null }).etag = input.etag;
        }
        (vendor as { lastPolledAt: string | null }).lastPolledAt = input.lastPolledAt.toISOString();
      },
      enqueueDiffSpecJob: async (payload) => {
        enqueuedJobs.push(payload);
      },
      insertChangelogChange: async (input) => {
        const exists = changelogEntries.some((e) => e.entryId === input.detail.entryId);
        if (exists) return { inserted: false };
        changelogEntries.push({
          kind: input.kind,
          reason: input.detail.reason,
          entryId: input.detail.entryId
        });
        return { inserted: true };
      }
    };

    // Empty/short cronSecret must fail closed (401)
    const emptySecretRes = await handleSpecWatchRequest(
      new Request("https://edge.local/spec-watch", { method: "POST" }),
      { ...deps, cronSecret: "" }
    );
    expect(emptySecretRes.status).toBe(401);

    // Unauthorized cron request rejected
    const badAuth = await handleSpecWatchRequest(
      new Request("https://edge.local/spec-watch", { method: "POST" }),
      deps
    );
    expect(badAuth.status).toBe(401);

    // 1. Initial poll stores snapshot, sets ETag, enqueues diff_spec, and parses changelog
    const r1 = await handleSpecWatchRequest(
      new Request("https://edge.local/spec-watch", {
        method: "POST",
        headers: { "x-patchwire-cron-secret": "cron-secret-value-0123456789" }
      }),
      deps
    );
    expect(r1.status).toBe(200);
    expect(snapshots).toHaveLength(1);
    expect(uploadedPaths).toHaveLength(1);
    expect(enqueuedJobs).toHaveLength(1);
    expect(vendor.etag).toBe('"etag-v1"');
    expect(changelogEntries).toHaveLength(1);
    expect(changelogEntries[0]?.kind).toBe("breaking");

    // 2. Identical spec hash (even without 304) produces zero new snapshots/jobs/changelog rows
    const r2 = await handleSpecWatchRequest(
      new Request("https://edge.local/spec-watch", {
        method: "POST",
        headers: { "x-patchwire-cron-secret": "cron-secret-value-0123456789" }
      }),
      deps
    );
    expect(r2.status).toBe(200);
    expect(snapshots).toHaveLength(1);
    expect(enqueuedJobs).toHaveLength(1);
    expect(changelogEntries).toHaveLength(1);

    // 3. Failed poll (500) preserves existing snapshot and ETag
    specMode = "fail_500";
    const r3 = await handleSpecWatchRequest(
      new Request("https://edge.local/spec-watch", {
        method: "POST",
        headers: { "x-patchwire-cron-secret": "cron-secret-value-0123456789" }
      }),
      deps
    );
    expect(r3.status).toBe(200);
    const body3 = (await r3.json()) as { outcomes: Array<{ status: string }> };
    expect(body3.outcomes[0]?.status).toBe("error");
    expect(snapshots).toHaveLength(1);
    expect(vendor.etag).toBe('"etag-v1"');

    // 4. Recovery on next poll with conditional 304 Not Modified
    specMode = "304";
    const r4 = await handleSpecWatchRequest(
      new Request("https://edge.local/spec-watch", {
        method: "POST",
        headers: { "x-patchwire-cron-secret": "cron-secret-value-0123456789" }
      }),
      deps
    );
    expect(r4.status).toBe(200);
    const body4 = (await r4.json()) as { outcomes: Array<{ status: string; error?: string }> };
    expect(body4.outcomes[0]?.error).toBeUndefined();
    expect(body4.outcomes[0]?.status).toBe("not_modified");
    expect(snapshots).toHaveLength(1);
  });

  it("parses HTML/Atom changelog entries conservatively and strips unsafe schemes & encoded tags", () => {
    const html = `
      <section>
        <h2>2026-11-18: Deprecation of legacy source tokens</h2>
        <p>Legacy source tokens are deprecated; migrate to PaymentMethods.</p>
      </section>
    `;
    const entries = parseChangelogEntries(html, "https://stripe.com/docs/changelog");
    expect(entries).toHaveLength(1);
    expect(entries[0]?.kind).toBe("deprecation");
    expect(entries[0]?.detail.source).toBe("changelog");
    expect(entries[0]?.detail.confidence).toBeLessThan(0.8);
    expect(entries[0]?.detail.changelogUrl).toBe("https://stripe.com/docs/changelog");

    const maliciousAtom = `
      <feed>
        <entry>
          <id>xss-1</id>
          <title>Breaking &lt;script&gt;alert(1)&lt;/script&gt; update</title>
          <link href="javascript:alert(1)" />
          <summary>Removed field</summary>
        </entry>
      </feed>
    `;
    const sanitized = parseChangelogEntries(maliciousAtom, "https://stripe.com/docs/changelog");
    expect(sanitized).toHaveLength(1);
    expect(sanitized[0]?.detail.changelogUrl).toBe("https://stripe.com/docs/changelog");
    expect(sanitized[0]?.title).not.toContain("<script>");
    expect(sanitized[0]?.detail.summary).not.toContain("<script>");
  });
});
