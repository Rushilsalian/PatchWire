import type {
  ChangeKind,
  DiffSpecJobPayload,
  SpecChangeDetail,
  VendorRecord
} from "../../../packages/shared/src/index.js";
import { parseChangelogEntries } from "./changelog.js";
import { safeFetchWithLimits } from "./ssrf.js";

const DEFAULT_MAX_SPEC_BYTES = 32 * 1024 * 1024;
const DEFAULT_MAX_CHANGELOG_BYTES = 2 * 1024 * 1024;
const DEFAULT_FETCH_TIMEOUT_MS = 20_000;
const ALLOWED_SNAPSHOT_CONTENT_TYPES = new Set([
  "application/json",
  "application/yaml",
  "text/yaml",
  "text/plain"
]);

export interface SpecWatchDeps {
  readonly cronSecret: string;
  readonly allowedVendorHosts?: readonly string[] | undefined;
  readonly maxSpecBytes?: number | undefined;
  readonly maxChangelogBytes?: number | undefined;
  readonly fetchTimeoutMs?: number | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly resolveHostIps: (hostname: string) => Promise<readonly string[]>;
  readonly now?: (() => Date) | undefined;
  listDueVendors(now: Date): Promise<readonly VendorRecord[]>;
  getLatestSnapshot(
    vendorId: string
  ): Promise<{ readonly id: string; readonly contentHash: string } | null>;
  findSnapshotByHash(
    vendorId: string,
    contentHash: string
  ): Promise<{ readonly id: string } | null>;
  uploadSnapshot(storagePath: string, content: Uint8Array, contentType: string): Promise<void>;
  insertSnapshot(input: {
    readonly vendorId: string;
    readonly versionLabel: string | null;
    readonly contentHash: string;
    readonly storagePath: string;
    readonly fetchedAt: Date;
  }): Promise<{ readonly id: string; readonly inserted: boolean }>;
  updateVendorPollState(input: {
    readonly vendorId: string;
    readonly lastPolledAt: Date;
    readonly etag?: string | null | undefined;
  }): Promise<void>;
  enqueueDiffSpecJob(payload: DiffSpecJobPayload): Promise<void>;
  insertChangelogChange(input: {
    readonly vendorId: string;
    readonly toSnapshotId: string;
    readonly kind: ChangeKind;
    readonly detail: SpecChangeDetail;
  }): Promise<{ readonly inserted: boolean }>;
}

export interface VendorPollOutcome {
  readonly vendorSlug: string;
  readonly status: "not_modified" | "unchanged_hash" | "new_snapshot" | "error";
  readonly snapshotId?: string | undefined;
  readonly changelogAdded: number;
  readonly error?: string | undefined;
}

async function sha256Bytes(bytes: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await sha256Bytes(bytes);
  return Array.from(digest)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Constant-time string comparison by hashing both inputs to fixed 32-byte SHA-256 digests
 * so comparison work does not depend on input length.
 */
async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [aHash, bHash] = await Promise.all([
    sha256Bytes(enc.encode(a)),
    sha256Bytes(enc.encode(b))
  ]);
  let diff = 0;
  for (let i = 0; i < 32; i += 1) {
    diff |= (aHash[i] ?? 0) ^ (bHash[i] ?? 0);
  }
  return diff === 0;
}

function sanitizeSnapshotContentType(rawHeader: string | null): string {
  const normalized = rawHeader?.split(";")[0]?.trim().toLowerCase() ?? "";
  return ALLOWED_SNAPSHOT_CONTENT_TYPES.has(normalized) ? normalized : "application/json";
}

function extractVersionLabel(bytes: Uint8Array): string | null {
  try {
    const text = new TextDecoder().decode(bytes.slice(0, 65_536));
    const versionMatch = /"version"\s*:\s*"([^"]{1,64})"/.exec(text);
    if (versionMatch?.[1]) {
      return versionMatch[1];
    }
  } catch {
    // Ignore non-UTF8 or non-JSON preview
  }
  return null;
}

/**
 * Core HTTP handler for the `spec-watch` Supabase Edge Function (ADR-005).
 * Fails closed if `cronSecret` is missing, enforces SSRF protections and byte caps,
 * stores snapshots idempotently, enqueues `diff_spec`, and isolates poll errors.
 */
export async function handleSpecWatchRequest(
  req: Request,
  deps: SpecWatchDeps
): Promise<Response> {
  if (req.method !== "POST" && req.method !== "GET") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { "content-type": "application/json" }
    });
  }

  if (!deps.cronSecret || deps.cronSecret.length < 16) {
    return new Response(JSON.stringify({ error: "Unauthorized" }), {
      status: 401,
      headers: { "content-type": "application/json" }
    });
  }

  const provided = req.headers.get("x-patchwire-cron-secret") ?? "";
  if (!(await timingSafeEqualStrings(provided, deps.cronSecret))) {
    return new Response(JSON.stringify({ error: "Unauthorized" }), {
      status: 401,
      headers: { "content-type": "application/json" }
    });
  }

  const now = (deps.now ?? (() => new Date()))();
  const maxSpecBytes = deps.maxSpecBytes ?? DEFAULT_MAX_SPEC_BYTES;
  const maxChangelogBytes = deps.maxChangelogBytes ?? DEFAULT_MAX_CHANGELOG_BYTES;
  const timeoutMs = deps.fetchTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;

  const dueVendors = await deps.listDueVendors(now);
  const outcomes: VendorPollOutcome[] = [];

  for (const vendor of dueVendors) {
    let changelogAdded = 0;
    let activeSnapshotId: string | null = null;

    try {
      const latestBefore = await deps.getLatestSnapshot(vendor.id);
      activeSnapshotId = latestBefore?.id ?? null;

      if (vendor.specUrl) {
        const headers: Record<string, string> = {
          accept: "application/json, application/yaml, text/yaml, */*;q=0.5",
          "user-agent": "Patchwire-SpecWatcher/1.0"
        };
        if (vendor.etag) {
          headers["if-none-match"] = vendor.etag;
        }

        const fetched = await safeFetchWithLimits(
          vendor.specUrl,
          { method: "GET", headers },
          {
            maxBytes: maxSpecBytes,
            timeoutMs,
            allowedHosts: deps.allowedVendorHosts,
            fetchImpl: deps.fetchImpl,
            resolveHostIps: deps.resolveHostIps
          }
        );

        if (fetched.status === 304) {
          await deps.updateVendorPollState({
            vendorId: vendor.id,
            lastPolledAt: now
          });
          changelogAdded = await pollChangelogBestEffort(
            vendor,
            activeSnapshotId,
            deps,
            maxChangelogBytes,
            timeoutMs
          );
          outcomes.push({
            vendorSlug: vendor.slug,
            status: "not_modified",
            changelogAdded
          });
          continue;
        }

        if (fetched.status < 200 || fetched.status >= 300) {
          throw new Error(`Vendor spec returned HTTP ${fetched.status}`);
        }

        const contentHash = await sha256Hex(fetched.body);
        const existing = await deps.findSnapshotByHash(vendor.id, contentHash);
        const newEtag = fetched.headers.get("etag");

        if (existing) {
          activeSnapshotId = existing.id;
          await deps.updateVendorPollState({
            vendorId: vendor.id,
            lastPolledAt: now,
            ...(newEtag !== null ? { etag: newEtag } : {})
          });
          changelogAdded = await pollChangelogBestEffort(
            vendor,
            activeSnapshotId,
            deps,
            maxChangelogBytes,
            timeoutMs
          );
          outcomes.push({
            vendorSlug: vendor.slug,
            status: "unchanged_hash",
            snapshotId: existing.id,
            changelogAdded
          });
          continue;
        }

        const storagePath = `${vendor.slug}/${contentHash}.json`;
        const contentType = sanitizeSnapshotContentType(fetched.headers.get("content-type"));
        await deps.uploadSnapshot(storagePath, fetched.body, contentType);

        const inserted = await deps.insertSnapshot({
          vendorId: vendor.id,
          versionLabel: extractVersionLabel(fetched.body),
          contentHash,
          storagePath,
          fetchedAt: now
        });

        activeSnapshotId = inserted.id;
        await deps.updateVendorPollState({
          vendorId: vendor.id,
          lastPolledAt: now,
          ...(newEtag !== null ? { etag: newEtag } : {})
        });

        if (inserted.inserted) {
          await deps.enqueueDiffSpecJob({
            type: "diff_spec",
            vendorId: vendor.id,
            fromSnapshotId: latestBefore?.id ?? null,
            toSnapshotId: inserted.id
          });
        }

        changelogAdded = await pollChangelogBestEffort(
          vendor,
          activeSnapshotId,
          deps,
          maxChangelogBytes,
          timeoutMs
        );
        outcomes.push({
          vendorSlug: vendor.slug,
          status: inserted.inserted ? "new_snapshot" : "unchanged_hash",
          snapshotId: inserted.id,
          changelogAdded
        });
      } else {
        await deps.updateVendorPollState({ vendorId: vendor.id, lastPolledAt: now });
        changelogAdded = await pollChangelogBestEffort(
          vendor,
          activeSnapshotId,
          deps,
          maxChangelogBytes,
          timeoutMs
        );
        outcomes.push({
          vendorSlug: vendor.slug,
          status: "unchanged_hash",
          changelogAdded
        });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown poll error";
      outcomes.push({
        vendorSlug: vendor.slug,
        status: "error",
        changelogAdded,
        error: message
      });
    }
  }

  return new Response(
    JSON.stringify({
      ok: true,
      polledAt: now.toISOString(),
      vendorsChecked: dueVendors.length,
      outcomes
    }),
    {
      status: 200,
      headers: { "content-type": "application/json" }
    }
  );
}

async function pollChangelogBestEffort(
  vendor: VendorRecord,
  toSnapshotId: string | null,
  deps: SpecWatchDeps,
  maxChangelogBytes: number,
  timeoutMs: number
): Promise<number> {
  if (!vendor.changelogUrl || !toSnapshotId) {
    return 0;
  }

  try {
    const fetched = await safeFetchWithLimits(
      vendor.changelogUrl,
      {
        method: "GET",
        headers: {
          accept: "application/atom+xml, application/rss+xml, text/html, */*;q=0.5",
          "user-agent": "Patchwire-SpecWatcher/1.0"
        }
      },
      {
        maxBytes: maxChangelogBytes,
        timeoutMs,
        allowedHosts: deps.allowedVendorHosts,
        fetchImpl: deps.fetchImpl,
        resolveHostIps: deps.resolveHostIps
      }
    );

    if (fetched.status < 200 || fetched.status >= 300) {
      return 0;
    }

    const bodyText = new TextDecoder().decode(fetched.body);
    const entries = parseChangelogEntries(bodyText, fetched.finalUrl);
    let insertedCount = 0;

    for (const entry of entries) {
      const res = await deps.insertChangelogChange({
        vendorId: vendor.id,
        toSnapshotId,
        kind: entry.kind,
        detail: entry.detail
      });
      if (res.inserted) {
        insertedCount += 1;
      }
    }

    return insertedCount;
  } catch {
    return 0;
  }
}
