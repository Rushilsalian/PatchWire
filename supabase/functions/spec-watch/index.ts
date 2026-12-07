import type {
  ChangeKind,
  DiffSpecJobPayload,
  SpecChangeDetail,
  VendorRecord
} from "../../../packages/shared/src/index.js";
import { handleSpecWatchRequest, type SpecWatchDeps } from "./handler.js";

const SNAPSHOT_BUCKET = "noesis_patchwire_snapshots";
const DEFAULT_ALLOWED_VENDOR_HOSTS = [
  "raw.githubusercontent.com",
  "github.com",
  "stripe.com"
] as const;

interface SupabaseRestVendorRow {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly spec_url: string | null;
  readonly changelog_url: string | null;
  readonly spec_format: "openapi" | "changelog_only";
  readonly poll_interval_min: number;
  readonly etag: string | null;
  readonly last_polled_at: string | null;
}

function createSupabaseRestDeps(
  supabaseUrl: string,
  serviceRoleKey: string,
  cronSecret: string,
  allowedVendorHosts: readonly string[]
): SpecWatchDeps {
  const baseUrl = supabaseUrl.replace(/\/+$/, "");
  const authHeaders = {
    apikey: serviceRoleKey,
    authorization: `Bearer ${serviceRoleKey}`,
    "content-type": "application/json"
  };

  return {
    cronSecret,
    allowedVendorHosts,
    async resolveHostIps(hostname: string): Promise<readonly string[]> {
      const [v4, v6] = await Promise.all([
        Deno.resolveDns(hostname, "A").catch(() => [] as string[]),
        Deno.resolveDns(hostname, "AAAA").catch(() => [] as string[])
      ]);
      return [...v4, ...v6];
    },
    async listDueVendors(now: Date): Promise<readonly VendorRecord[]> {
      const res = await fetch(
        `${baseUrl}/rest/v1/noesis_patchwire_vendors?select=id,slug,name,spec_url,changelog_url,spec_format,poll_interval_min,etag,last_polled_at`,
        { headers: authHeaders }
      );
      if (!res.ok) {
        throw new Error(`Failed to load vendors: ${res.status}`);
      }
      const rows = (await res.json()) as readonly SupabaseRestVendorRow[];
      const nowMs = now.getTime();
      return rows
        .filter((row) => {
          if (!row.last_polled_at) return true;
          const dueAtMs =
            new Date(row.last_polled_at).getTime() + row.poll_interval_min * 60 * 1000;
          return nowMs >= dueAtMs;
        })
        .map((row) => ({
          id: row.id,
          slug: row.slug,
          name: row.name,
          specUrl: row.spec_url,
          changelogUrl: row.changelog_url,
          specFormat: row.spec_format,
          pollIntervalMin: row.poll_interval_min,
          etag: row.etag,
          lastPolledAt: row.last_polled_at
        }));
    },
    async getLatestSnapshot(vendorId: string) {
      const res = await fetch(
        `${baseUrl}/rest/v1/noesis_patchwire_spec_snapshots?select=id,content_hash&vendor_id=eq.${encodeURIComponent(
          vendorId
        )}&order=fetched_at.desc&limit=1`,
        { headers: authHeaders }
      );
      if (!res.ok) {
        throw new Error(`Failed to fetch latest snapshot: ${res.status}`);
      }
      const rows = (await res.json()) as ReadonlyArray<{ id: string; content_hash: string }>;
      const first = rows[0];
      return first ? { id: first.id, contentHash: first.content_hash } : null;
    },
    async findSnapshotByHash(vendorId: string, contentHash: string) {
      const res = await fetch(
        `${baseUrl}/rest/v1/noesis_patchwire_spec_snapshots?select=id&vendor_id=eq.${encodeURIComponent(
          vendorId
        )}&content_hash=eq.${encodeURIComponent(contentHash)}&limit=1`,
        { headers: authHeaders }
      );
      if (!res.ok) {
        throw new Error(`Failed to query snapshot hash: ${res.status}`);
      }
      const rows = (await res.json()) as ReadonlyArray<{ id: string }>;
      return rows[0] ? { id: rows[0].id } : null;
    },
    async uploadSnapshot(storagePath: string, content: Uint8Array, contentType: string) {
      const bodyCopy = new Uint8Array(content.byteLength);
      bodyCopy.set(content);
      const res = await fetch(`${baseUrl}/storage/v1/object/${SNAPSHOT_BUCKET}/${storagePath}`, {
        method: "POST",
        headers: {
          apikey: serviceRoleKey,
          authorization: `Bearer ${serviceRoleKey}`,
          "content-type": contentType,
          "x-upsert": "true"
        },
        body: bodyCopy
      });
      if (!res.ok) {
        throw new Error(`Storage upload failed (${res.status})`);
      }
    },
    async insertSnapshot(input) {
      const res = await fetch(
        `${baseUrl}/rest/v1/noesis_patchwire_spec_snapshots?on_conflict=vendor_id,content_hash`,
        {
          method: "POST",
          headers: {
            ...authHeaders,
            prefer: "resolution=ignore-duplicates,return=representation"
          },
          body: JSON.stringify({
            vendor_id: input.vendorId,
            version_label: input.versionLabel,
            content_hash: input.contentHash,
            storage_path: input.storagePath,
            fetched_at: input.fetchedAt.toISOString()
          })
        }
      );
      if (!res.ok) {
        throw new Error(`Insert snapshot failed (${res.status})`);
      }
      const rows = (await res.json()) as ReadonlyArray<{ id: string }>;
      if (rows[0]?.id) {
        return { id: rows[0].id, inserted: true };
      }
      const existing = await this.findSnapshotByHash(input.vendorId, input.contentHash);
      if (!existing) {
        throw new Error("Snapshot insert returned empty and existing row was not found");
      }
      return { id: existing.id, inserted: false };
    },
    async updateVendorPollState(input) {
      const patch: Record<string, string | null> = {
        last_polled_at: input.lastPolledAt.toISOString()
      };
      if (input.etag !== undefined) {
        patch.etag = input.etag;
      }
      const res = await fetch(
        `${baseUrl}/rest/v1/noesis_patchwire_vendors?id=eq.${encodeURIComponent(input.vendorId)}`,
        {
          method: "PATCH",
          headers: authHeaders,
          body: JSON.stringify(patch)
        }
      );
      if (!res.ok) {
        throw new Error(`Failed to update vendor poll state (${res.status})`);
      }
    },
    async enqueueDiffSpecJob(payload: DiffSpecJobPayload) {
      const res = await fetch(`${baseUrl}/rest/v1/rpc/noesis_patchwire_pgmq_send`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          queue_name: "noesis_patchwire_jobs",
          msg: payload
        })
      });
      if (!res.ok) {
        throw new Error(`Failed to enqueue diff_spec job (${res.status})`);
      }
    },
    async insertChangelogChange(input: {
      readonly vendorId: string;
      readonly toSnapshotId: string;
      readonly kind: ChangeKind;
      readonly detail: SpecChangeDetail;
    }) {
      const res = await fetch(`${baseUrl}/rest/v1/noesis_patchwire_changes`, {
        method: "POST",
        headers: {
          ...authHeaders,
          prefer: "resolution=ignore-duplicates,return=representation"
        },
        body: JSON.stringify({
          vendor_id: input.vendorId,
          from_snapshot_id: null,
          to_snapshot_id: input.toSnapshotId,
          kind: input.kind,
          method: null,
          path: null,
          operation_id: null,
          detail: input.detail
        })
      });
      if (!res.ok) {
        return { inserted: false };
      }
      const rows = (await res.json()) as ReadonlyArray<{ id: string }>;
      return { inserted: rows.length > 0 };
    }
  };
}

Deno.serve(async (req: Request): Promise<Response> => {
  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const cronSecret = Deno.env.get("PATCHWIRE_CRON_SECRET");

  if (!supabaseUrl || !serviceRoleKey || !cronSecret || cronSecret.length < 16) {
    return new Response(JSON.stringify({ error: "Server configuration error" }), {
      status: 500,
      headers: { "content-type": "application/json" }
    });
  }

  const rawHosts = Deno.env.get("PATCHWIRE_ALLOWED_VENDOR_HOSTS");
  const allowedHosts = rawHosts
    ? rawHosts
        .split(",")
        .map((h) => h.trim())
        .filter((h) => h.length > 0)
    : [...DEFAULT_ALLOWED_VENDOR_HOSTS];

  const deps = createSupabaseRestDeps(supabaseUrl, serviceRoleKey, cronSecret, allowedHosts);
  return handleSpecWatchRequest(req, deps);
});
