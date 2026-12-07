import { randomUUID } from "node:crypto";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PgVendorStore } from "../../apps/api/src/routes/vendors.js";
import { PgDiffSpecStore, processDiffSpecJob } from "../../apps/worker/src/index.js";
import { BASE_MINIMAL_SPEC, NEXT_MINIMAL_SPEC } from "../fixtures/minimal-specs.js";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;

describe("Phase 2 Live Postgres Spec Watcher, Fan-Out, and pgmq Wrapper", () => {
  let pool: Pool;
  const runTag = randomUUID().slice(0, 8);
  const createdSnapshotIds: string[] = [];
  const createdOrgIds: string[] = [];

  beforeAll(async () => {
    if (!TEST_DATABASE_URL) {
      throw new Error(
        "TEST_DATABASE_URL must be set to a migrated hosted Supabase/Postgres instance. Refusing to skip."
      );
    }
    pool = new Pool({
      connectionString: TEST_DATABASE_URL,
      connectionTimeoutMillis: 5000
    });
    await pool.query("SELECT 1");
  });

  afterAll(async () => {
    if (pool) {
      for (const id of createdSnapshotIds) {
        await pool
          .query("DELETE FROM noesis_patchwire_changes WHERE to_snapshot_id = $1 OR from_snapshot_id = $1", [id])
          .catch(() => undefined);
        await pool
          .query("DELETE FROM noesis_patchwire_spec_snapshots WHERE id = $1", [id])
          .catch(() => undefined);
      }
      for (const orgId of createdOrgIds) {
        await pool
          .query("DELETE FROM noesis_patchwire_orgs WHERE id = $1", [orgId])
          .catch(() => undefined);
      }
      await pool.end();
    }
  });

  it("seeds Stripe vendor at 30-minute poll interval and enforces noesis_patchwire_pgmq_send allowlist", async () => {
    const vendorStore = new PgVendorStore(pool);
    const vendor = await vendorStore.getVendorBySlug({ userId: null, orgId: null }, "stripe");
    expect(vendor).not.toBeNull();
    expect(vendor?.pollIntervalMin).toBe(30);

    await expect(
      pool.query("SELECT public.noesis_patchwire_pgmq_send('other_queue', '{}'::jsonb)")
    ).rejects.toThrow(/Unsupported queue name/);
  });

  it("runs PgDiffSpecStore + idempotent fan-out for breaking changes", async () => {
    const vendorStore = new PgVendorStore(pool);
    const stripe = await vendorStore.getVendorBySlug({ userId: null, orgId: null }, "stripe");
    expect(stripe).not.toBeNull();
    if (!stripe) return;

    const snap1Id = randomUUID();
    const snap2Id = randomUUID();
    createdSnapshotIds.push(snap1Id, snap2Id);

    const rawSpecs = new Map<string, string>([
      [`test/${runTag}/v1.json`, JSON.stringify(BASE_MINIMAL_SPEC)],
      [`test/${runTag}/v2.json`, JSON.stringify(NEXT_MINIMAL_SPEC)]
    ]);

    await pool.query(
      `INSERT INTO noesis_patchwire_spec_snapshots (id, vendor_id, version_label, content_hash, storage_path)
       VALUES ($1, $2, '1.0', $3, $4), ($5, $2, '2.0', $6, $7)`,
      [
        snap1Id,
        stripe.id,
        `hash-1-${runTag}`,
        `test/${runTag}/v1.json`,
        snap2Id,
        `hash-2-${runTag}`,
        `test/${runTag}/v2.json`
      ]
    );

    const diffStore = new PgDiffSpecStore(pool, async (storagePath) => {
      const text = rawSpecs.get(storagePath);
      if (!text) throw new Error(`Missing test spec ${storagePath}`);
      return text;
    });

    const first = await processDiffSpecJob(diffStore, {
      type: "diff_spec",
      vendorId: stripe.id,
      fromSnapshotId: snap1Id,
      toSnapshotId: snap2Id
    });
    expect(first.newlyInserted).toBeGreaterThan(0);

    const retry = await processDiffSpecJob(diffStore, {
      type: "diff_spec",
      vendorId: stripe.id,
      fromSnapshotId: snap1Id,
      toSnapshotId: snap2Id
    });
    expect(retry.newlyInserted).toBe(0);
    expect(retry.scansEnqueued).toBe(0);
  });
});

