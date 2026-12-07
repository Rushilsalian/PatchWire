import { Router, type Request, type Response } from "express";
import { z } from "zod";
import type {
  ChangeKind,
  OrgTxContext,
  SpecChangeDetail,
  SpecSnapshotRecord,
  VendorChangeRecord,
  VendorChangesResponse,
  VendorListResponse,
  VendorRecord,
  VendorSpecFormat,
  VendorSummary
} from "@patchwire/shared";
import type { AuthMiddleware, AuthenticatedRequest } from "../auth/middleware.js";
import { type PoolLike, withOrgTx } from "../db/tx.js";

export interface ListVendorChangesFilter {
  readonly kind?: ChangeKind | undefined;
  readonly since?: Date | undefined;
  readonly limit?: number | undefined;
}

export interface VendorStore {
  listVendors(ctx: OrgTxContext): Promise<readonly VendorSummary[]>;
  getVendorBySlug(ctx: OrgTxContext, slug: string): Promise<VendorRecord | null>;
  listVendorChanges(
    ctx: OrgTxContext,
    vendorId: string,
    filter: ListVendorChangesFilter
  ): Promise<readonly VendorChangeRecord[]>;
}

interface PgVendorRow {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly spec_url: string | null;
  readonly changelog_url: string | null;
  readonly spec_format: VendorSpecFormat;
  readonly poll_interval_min: number;
  readonly etag: string | null;
  readonly last_polled_at: Date | string | null;
  readonly snap_id?: string | null | undefined;
  readonly snap_version_label?: string | null | undefined;
  readonly snap_content_hash?: string | null | undefined;
  readonly snap_storage_path?: string | null | undefined;
  readonly snap_fetched_at?: Date | string | null | undefined;
}

interface PgChangeRow {
  readonly id: string;
  readonly vendor_id: string;
  readonly from_snapshot_id: string | null;
  readonly to_snapshot_id: string;
  readonly kind: ChangeKind;
  readonly method: string | null;
  readonly path: string | null;
  readonly operation_id: string | null;
  readonly detail: SpecChangeDetail;
  readonly detected_at: Date | string;
}

function toIsoString(val: Date | string): string {
  return val instanceof Date ? val.toISOString() : new Date(val).toISOString();
}

function mapVendorRow(row: PgVendorRow): VendorRecord {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    specUrl: row.spec_url,
    changelogUrl: row.changelog_url,
    specFormat: row.spec_format,
    pollIntervalMin: Number(row.poll_interval_min),
    etag: row.etag,
    lastPolledAt: row.last_polled_at === null ? null : toIsoString(row.last_polled_at)
  };
}

/**
 * Postgres-backed VendorStore running every query strictly inside `withOrgTx`.
 */
export class PgVendorStore implements VendorStore {
  private readonly pool: PoolLike;

  public constructor(pool: PoolLike) {
    this.pool = pool;
  }

  public async listVendors(ctx: OrgTxContext): Promise<readonly VendorSummary[]> {
    return withOrgTx(this.pool, ctx, async (client) => {
      const res = await client.query<PgVendorRow>(
        `SELECT
           v.id,
           v.slug,
           v.name,
           v.spec_url,
           v.changelog_url,
           v.spec_format,
           v.poll_interval_min,
           v.etag,
           v.last_polled_at,
           s.id AS snap_id,
           s.version_label AS snap_version_label,
           s.content_hash AS snap_content_hash,
           s.storage_path AS snap_storage_path,
           s.fetched_at AS snap_fetched_at
         FROM noesis_patchwire_vendors v
         LEFT JOIN LATERAL (
           SELECT id, version_label, content_hash, storage_path, fetched_at
             FROM noesis_patchwire_spec_snapshots
            WHERE vendor_id = v.id
            ORDER BY fetched_at DESC
            LIMIT 1
         ) s ON true
         ORDER BY v.slug ASC`
      );

      return res.rows.map((row) => {
        const base = mapVendorRow(row);
        const latestSnapshot: SpecSnapshotRecord | null =
          row.snap_id && row.snap_content_hash && row.snap_storage_path && row.snap_fetched_at
            ? {
                id: row.snap_id,
                vendorId: row.id,
                versionLabel: row.snap_version_label ?? null,
                contentHash: row.snap_content_hash,
                storagePath: row.snap_storage_path,
                fetchedAt: toIsoString(row.snap_fetched_at)
              }
            : null;
        return {
          ...base,
          latestSnapshot
        };
      });
    });
  }

  public async getVendorBySlug(ctx: OrgTxContext, slug: string): Promise<VendorRecord | null> {
    return withOrgTx(this.pool, ctx, async (client) => {
      const res = await client.query<PgVendorRow>(
        `SELECT id, slug, name, spec_url, changelog_url, spec_format, poll_interval_min, etag, last_polled_at
           FROM noesis_patchwire_vendors
          WHERE slug = $1
          LIMIT 1`,
        [slug]
      );
      const row = res.rows[0];
      return row ? mapVendorRow(row) : null;
    });
  }

  public async listVendorChanges(
    ctx: OrgTxContext,
    vendorId: string,
    filter: ListVendorChangesFilter
  ): Promise<readonly VendorChangeRecord[]> {
    return withOrgTx(this.pool, ctx, async (client) => {
      const params: unknown[] = [vendorId];
      const clauses: string[] = ["vendor_id = $1"];

      if (filter.kind) {
        params.push(filter.kind);
        clauses.push(`kind = $${params.length}`);
      }
      if (filter.since) {
        params.push(filter.since.toISOString());
        clauses.push(`detected_at >= $${params.length}`);
      }

      const limit = Math.min(Math.max(filter.limit ?? 100, 1), 500);
      params.push(limit);

      const res = await client.query<PgChangeRow>(
        `SELECT id, vendor_id, from_snapshot_id, to_snapshot_id, kind, method, path, operation_id, detail, detected_at
           FROM noesis_patchwire_changes
          WHERE ${clauses.join(" AND ")}
          ORDER BY detected_at DESC, id DESC
          LIMIT $${params.length}`,
        params
      );

      return res.rows.map((row) => ({
        id: row.id,
        vendorId: row.vendor_id,
        fromSnapshotId: row.from_snapshot_id,
        toSnapshotId: row.to_snapshot_id,
        kind: row.kind,
        method: row.method,
        path: row.path,
        operationId: row.operation_id,
        detail: row.detail,
        detectedAt: toIsoString(row.detected_at)
      }));
    });
  }
}

/**
 * In-memory VendorStore for unit and HTTP route testing without a database.
 */
export class InMemoryVendorStore implements VendorStore {
  private readonly vendors: VendorRecord[] = [];
  private readonly snapshots: SpecSnapshotRecord[] = [];
  private readonly changes: VendorChangeRecord[] = [];

  public addVendor(vendor: VendorRecord): void {
    this.vendors.push(vendor);
  }

  public addSnapshot(snapshot: SpecSnapshotRecord): void {
    this.snapshots.push(snapshot);
  }

  public addChange(change: VendorChangeRecord): void {
    this.changes.push(change);
  }

  public async listVendors(): Promise<readonly VendorSummary[]> {
    return [...this.vendors]
      .sort((a, b) => a.slug.localeCompare(b.slug))
      .map((vendor) => {
        const latest =
          this.snapshots
            .filter((s) => s.vendorId === vendor.id)
            .sort((a, b) => b.fetchedAt.localeCompare(a.fetchedAt))[0] ?? null;
        return {
          ...vendor,
          latestSnapshot: latest
        };
      });
  }

  public async getVendorBySlug(_ctx: OrgTxContext, slug: string): Promise<VendorRecord | null> {
    void _ctx;
    return this.vendors.find((v) => v.slug === slug) ?? null;
  }

  public async listVendorChanges(
    _ctx: OrgTxContext,
    vendorId: string,
    filter: ListVendorChangesFilter
  ): Promise<readonly VendorChangeRecord[]> {
    void _ctx;
    const sinceMs = filter.since?.getTime();
    const limit = Math.min(Math.max(filter.limit ?? 100, 1), 500);
    return this.changes
      .filter((c) => {
        if (c.vendorId !== vendorId) return false;
        if (filter.kind && c.kind !== filter.kind) return false;
        if (sinceMs !== undefined && new Date(c.detectedAt).getTime() < sinceMs) return false;
        return true;
      })
      .sort((a, b) => b.detectedAt.localeCompare(a.detectedAt))
      .slice(0, limit);
  }
}

const changesQuerySchema = z.object({
  kind: z.enum(["breaking", "deprecation", "additive"]).optional(),
  since: z
    .string()
    .trim()
    .refine((val) => !Number.isNaN(Date.parse(val)), {
      message: "Invalid ISO timestamp for 'since'"
    })
    .optional(),
  limit: z.coerce.number().int().min(1).max(500).optional()
});

const slugParamSchema = z.object({
  slug: z.string().trim().min(1).max(64).regex(/^[a-z0-9-]+$/)
});

export interface VendorsRouterDeps {
  readonly vendorStore: VendorStore;
  readonly authMiddleware: AuthMiddleware;
}

/**
 * Creates `/v1/vendors` routes protected by `requireAuth` + `requireRole("viewer")`.
 */
export function createVendorsRouter(deps: VendorsRouterDeps): Router {
  const router = Router();

  router.get(
    "/vendors",
    deps.authMiddleware.requireAuth,
    deps.authMiddleware.requireRole("viewer"),
    async (req: Request, res: Response): Promise<void> => {
      const auth = (req as AuthenticatedRequest).auth;
      if (!auth) {
        res.status(401).json({ error: "Authentication required" });
        return;
      }

      const vendors = await deps.vendorStore.listVendors(auth.context);
      const body: VendorListResponse = { vendors };
      res.status(200).json(body);
    }
  );

  router.get(
    "/vendors/:slug/changes",
    deps.authMiddleware.requireAuth,
    deps.authMiddleware.requireRole("viewer"),
    async (req: Request, res: Response): Promise<void> => {
      const auth = (req as AuthenticatedRequest).auth;
      if (!auth) {
        res.status(401).json({ error: "Authentication required" });
        return;
      }

      const paramParsed = slugParamSchema.safeParse(req.params);
      if (!paramParsed.success) {
        res.status(400).json({ error: "Invalid vendor slug" });
        return;
      }

      const queryParsed = changesQuerySchema.safeParse(req.query);
      if (!queryParsed.success) {
        res.status(400).json({ error: "Invalid query parameters" });
        return;
      }

      const vendor = await deps.vendorStore.getVendorBySlug(auth.context, paramParsed.data.slug);
      if (!vendor) {
        res.status(404).json({ error: "Vendor not found" });
        return;
      }

      const filter: ListVendorChangesFilter = {
        ...(queryParsed.data.kind !== undefined ? { kind: queryParsed.data.kind } : {}),
        ...(queryParsed.data.since !== undefined
          ? { since: new Date(queryParsed.data.since) }
          : {}),
        ...(queryParsed.data.limit !== undefined ? { limit: queryParsed.data.limit } : {})
      };
      const changes = await deps.vendorStore.listVendorChanges(auth.context, vendor.id, filter);
      const body: VendorChangesResponse = { vendor, changes };
      res.status(200).json(body);
    }
  );

  return router;
}
