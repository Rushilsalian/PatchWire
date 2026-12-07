import { randomUUID } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import type {
  ChangeKind,
  DiffSpecJobPayload,
  ScanRepoJobPayload,
  SpecChangeDetail,
  SpecSnapshotRecord
} from "@patchwire/shared";
import { type ClassifiedSpecChange, diffOpenApiSpecs } from "../spec-diff/differ.js";
import { parseUntrustedOpenApiSpec } from "../spec-diff/parser.js";

export interface LoadedSnapshot {
  readonly snapshot: SpecSnapshotRecord;
  readonly rawSpec: string;
}

export interface PersistedChangeResult {
  readonly changeId: string;
  readonly inserted: boolean;
}

export interface DiffSpecStore {
  loadSnapshot(snapshotId: string): Promise<LoadedSnapshot | null>;
  insertChange(input: {
    readonly vendorId: string;
    readonly fromSnapshotId: string | null;
    readonly toSnapshotId: string;
    readonly change: ClassifiedSpecChange;
  }): Promise<PersistedChangeResult>;
  fanoutBreakingChange(changeId: string): Promise<number>;
  recordWorkerAudit(input: {
    readonly action: string;
    readonly targetType: string;
    readonly targetId: string;
    readonly meta: Record<string, unknown>;
  }): Promise<void>;
}

export interface DiffSpecJobOutcome {
  readonly vendorId: string;
  readonly fromSnapshotId: string | null;
  readonly toSnapshotId: string;
  readonly baselineOnly: boolean;
  readonly totalDetected: number;
  readonly newlyInserted: number;
  readonly scansEnqueued: number;
}

/**
 * Processes a `diff_spec` queue job (`ADR-005`): loads snapshots, runs safe untrusted OpenAPI
 * parsing + semantic diffing, persists deduplicated changes, and triggers breaking-change fan-out.
 */
export async function processDiffSpecJob(
  store: DiffSpecStore,
  payload: DiffSpecJobPayload
): Promise<DiffSpecJobOutcome> {
  if (!payload.fromSnapshotId) {
    await store.recordWorkerAudit({
      action: "spec.diff_baseline_recorded",
      targetType: "spec_snapshot",
      targetId: payload.toSnapshotId,
      meta: { vendorId: payload.vendorId }
    });
    return {
      vendorId: payload.vendorId,
      fromSnapshotId: null,
      toSnapshotId: payload.toSnapshotId,
      baselineOnly: true,
      totalDetected: 0,
      newlyInserted: 0,
      scansEnqueued: 0
    };
  }

  const [fromLoaded, toLoaded] = await Promise.all([
    store.loadSnapshot(payload.fromSnapshotId),
    store.loadSnapshot(payload.toSnapshotId)
  ]);

  if (!fromLoaded || !toLoaded) {
    throw new Error(
      `Missing snapshot(s) for diff_spec job: from=${payload.fromSnapshotId}, to=${payload.toSnapshotId}`
    );
  }
  if (
    fromLoaded.snapshot.vendorId !== payload.vendorId ||
    toLoaded.snapshot.vendorId !== payload.vendorId
  ) {
    throw new Error(
      `Snapshot vendor mismatch for diff_spec job: expected ${payload.vendorId}`
    );
  }

  const [fromParsed, toParsed] = await Promise.all([
    parseUntrustedOpenApiSpec(fromLoaded.rawSpec),
    parseUntrustedOpenApiSpec(toLoaded.rawSpec)
  ]);

  const detected = diffOpenApiSpecs(fromParsed.doc, toParsed.doc);
  let newlyInserted = 0;
  let scansEnqueued = 0;

  for (const change of detected) {
    const persisted = await store.insertChange({
      vendorId: payload.vendorId,
      fromSnapshotId: payload.fromSnapshotId,
      toSnapshotId: payload.toSnapshotId,
      change
    });
    if (persisted.inserted) {
      newlyInserted += 1;
      if (change.kind === "breaking") {
        scansEnqueued += await store.fanoutBreakingChange(persisted.changeId);
      }
    }
  }

  await store.recordWorkerAudit({
    action: "spec.diff_completed",
    targetType: "spec_snapshot",
    targetId: payload.toSnapshotId,
    meta: {
      vendorId: payload.vendorId,
      fromSnapshotId: payload.fromSnapshotId,
      totalDetected: detected.length,
      newlyInserted,
      scansEnqueued
    }
  });

  return {
    vendorId: payload.vendorId,
    fromSnapshotId: payload.fromSnapshotId,
    toSnapshotId: payload.toSnapshotId,
    baselineOnly: false,
    totalDetected: detected.length,
    newlyInserted,
    scansEnqueued
  };
}

export interface SnapshotLoaderFn {
  (storagePath: string): Promise<string>;
}

/**
 * Postgres-backed `DiffSpecStore` running as `noesis_worker`.
 */
export class PgDiffSpecStore implements DiffSpecStore {
  private readonly pool: Pool;
  private readonly loadStorageObject: SnapshotLoaderFn;

  public constructor(pool: Pool, loadStorageObject: SnapshotLoaderFn) {
    this.pool = pool;
    this.loadStorageObject = loadStorageObject;
  }

  public async loadSnapshot(snapshotId: string): Promise<LoadedSnapshot | null> {
    const res = await this.pool.query<{
      id: string;
      vendor_id: string;
      version_label: string | null;
      content_hash: string;
      storage_path: string;
      fetched_at: Date | string;
    }>(
      `SELECT id, vendor_id, version_label, content_hash, storage_path, fetched_at
         FROM noesis_patchwire_spec_snapshots
        WHERE id = $1
        LIMIT 1`,
      [snapshotId]
    );
    const row = res.rows[0];
    if (!row) {
      return null;
    }
    const rawSpec = await this.loadStorageObject(row.storage_path);
    return {
      snapshot: {
        id: row.id,
        vendorId: row.vendor_id,
        versionLabel: row.version_label,
        contentHash: row.content_hash,
        storagePath: row.storage_path,
        fetchedAt:
          row.fetched_at instanceof Date
            ? row.fetched_at.toISOString()
            : new Date(row.fetched_at).toISOString()
      },
      rawSpec
    };
  }

  public async insertChange(input: {
    readonly vendorId: string;
    readonly fromSnapshotId: string | null;
    readonly toSnapshotId: string;
    readonly change: ClassifiedSpecChange;
  }): Promise<PersistedChangeResult> {
    const res = await this.pool.query<{ id: string }>(
      `INSERT INTO noesis_patchwire_changes (
         vendor_id, from_snapshot_id, to_snapshot_id, kind, method, path, operation_id, detail
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
       ON CONFLICT (
         vendor_id,
         to_snapshot_id,
         kind,
         coalesce(method, ''),
         coalesce(path, ''),
         (detail->>'reason'),
         coalesce(detail->>'location', ''),
         coalesce(detail->>'entryId', '')
       )
       DO NOTHING
       RETURNING id`,
      [
        input.vendorId,
        input.fromSnapshotId,
        input.toSnapshotId,
        input.change.kind,
        input.change.method,
        input.change.path,
        input.change.operationId,
        JSON.stringify(input.change.detail)
      ]
    );

    const insertedId = res.rows[0]?.id;
    if (insertedId) {
      return { changeId: insertedId, inserted: true };
    }

    const existing = await this.pool.query<{ id: string }>(
      `SELECT id
         FROM noesis_patchwire_changes
        WHERE vendor_id = $1
          AND to_snapshot_id = $2
          AND kind = $3
          AND coalesce(method, '') = coalesce($4, '')
          AND coalesce(path, '') = coalesce($5, '')
          AND (detail->>'reason') = $6
          AND coalesce(detail->>'location', '') = coalesce($7, '')
          AND coalesce(detail->>'entryId', '') = coalesce($8, '')
        LIMIT 1`,
      [
        input.vendorId,
        input.toSnapshotId,
        input.change.kind,
        input.change.method,
        input.change.path,
        input.change.detail.reason,
        input.change.detail.location ?? "",
        input.change.detail.entryId ?? ""
      ]
    );
    const existingId = existing.rows[0]?.id;
    if (!existingId) {
      throw new Error("Failed to insert or locate change record");
    }
    return { changeId: existingId, inserted: false };
  }

  public async fanoutBreakingChange(changeId: string): Promise<number> {
    const client: PoolClient = await this.pool.connect();
    try {
      const res = await client.query<{ count: number }>(
        "SELECT public.noesis_patchwire_fanout_breaking_change($1) AS count",
        [changeId]
      );
      return Number(res.rows[0]?.count ?? 0);
    } finally {
      client.release();
    }
  }

  public async recordWorkerAudit(input: {
    readonly action: string;
    readonly targetType: string;
    readonly targetId: string;
    readonly meta: Record<string, unknown>;
  }): Promise<void> {
    await this.pool.query(
      `INSERT INTO noesis_patchwire_audit_log (org_id, actor_user_id, action, target_type, target_id, meta)
       VALUES (NULL, NULL, $1, $2, $3, $4::jsonb)`,
      [input.action, input.targetType, input.targetId, JSON.stringify(input.meta)]
    );
  }
}

export interface InMemoryRepoLink {
  readonly orgId: string;
  readonly repoId: string;
  readonly vendorId: string;
  readonly enabled: boolean;
  readonly installationActive: boolean;
}

export interface InMemoryStoredChange {
  readonly id: string;
  readonly vendorId: string;
  readonly fromSnapshotId: string | null;
  readonly toSnapshotId: string;
  readonly kind: ChangeKind;
  readonly method: string | null;
  readonly path: string | null;
  readonly operationId: string | null;
  readonly detail: SpecChangeDetail;
  readonly detectedAt: string;
}

/**
 * In-memory `DiffSpecStore` mirroring Postgres dedupe & `(repo, change)` fan-out semantics
 * for unit and end-to-end Phase 2 tests.
 */
export class InMemoryDiffSpecStore implements DiffSpecStore {
  public readonly snapshots = new Map<string, LoadedSnapshot>();
  public readonly changes: InMemoryStoredChange[] = [];
  public readonly repoLinks: InMemoryRepoLink[] = [];
  public readonly scans = new Map<string, { id: string; orgId: string; repoId: string; changeId: string }>();
  public readonly scanJobs: ScanRepoJobPayload[] = [];
  public readonly auditLogs: Array<{
    action: string;
    targetType: string;
    targetId: string;
    meta: Record<string, unknown>;
  }> = [];

  public addSnapshot(snapshot: SpecSnapshotRecord, rawSpec: string): void {
    this.snapshots.set(snapshot.id, { snapshot, rawSpec });
  }

  public addRepoLink(link: InMemoryRepoLink): void {
    this.repoLinks.push(link);
  }

  public async loadSnapshot(snapshotId: string): Promise<LoadedSnapshot | null> {
    return this.snapshots.get(snapshotId) ?? null;
  }

  private dedupeKey(
    vendorId: string,
    toSnapshotId: string,
    change: ClassifiedSpecChange
  ): string {
    return JSON.stringify([
      vendorId,
      toSnapshotId,
      change.kind,
      change.method ?? "",
      change.path ?? "",
      change.detail.reason,
      change.detail.location ?? "",
      change.detail.entryId ?? ""
    ]);
  }

  public async insertChange(input: {
    readonly vendorId: string;
    readonly fromSnapshotId: string | null;
    readonly toSnapshotId: string;
    readonly change: ClassifiedSpecChange;
  }): Promise<PersistedChangeResult> {
    const key = this.dedupeKey(input.vendorId, input.toSnapshotId, input.change);
    const existing = this.changes.find(
      (c) =>
        JSON.stringify([
          c.vendorId,
          c.toSnapshotId,
          c.kind,
          c.method ?? "",
          c.path ?? "",
          c.detail.reason,
          c.detail.location ?? "",
          c.detail.entryId ?? ""
        ]) === key
    );
    if (existing) {
      return { changeId: existing.id, inserted: false };
    }

    const changeId = randomUUID();
    this.changes.push({
      id: changeId,
      vendorId: input.vendorId,
      fromSnapshotId: input.fromSnapshotId,
      toSnapshotId: input.toSnapshotId,
      kind: input.change.kind,
      method: input.change.method,
      path: input.change.path,
      operationId: input.change.operationId,
      detail: input.change.detail,
      detectedAt: new Date().toISOString()
    });
    return { changeId, inserted: true };
  }

  public async fanoutBreakingChange(changeId: string): Promise<number> {
    const change = this.changes.find((c) => c.id === changeId);
    if (!change || change.kind !== "breaking") {
      return 0;
    }

    let enqueued = 0;
    for (const link of this.repoLinks) {
      if (link.vendorId !== change.vendorId || !link.enabled || !link.installationActive) {
        continue;
      }
      const scanKey = `${link.repoId}:${changeId}`;
      if (this.scans.has(scanKey)) {
        continue;
      }
      const scanId = randomUUID();
      this.scans.set(scanKey, {
        id: scanId,
        orgId: link.orgId,
        repoId: link.repoId,
        changeId
      });
      this.scanJobs.push({
        type: "scan_repo",
        orgId: link.orgId,
        repoId: link.repoId,
        changeId,
        scanId
      });
      enqueued += 1;
    }

    await this.recordWorkerAudit({
      action: "worker.fanout",
      targetType: "change",
      targetId: changeId,
      meta: { vendor_id: change.vendorId, enqueued }
    });
    return enqueued;
  }

  public async recordWorkerAudit(input: {
    readonly action: string;
    readonly targetType: string;
    readonly targetId: string;
    readonly meta: Record<string, unknown>;
  }): Promise<void> {
    this.auditLogs.push(input);
  }
}
