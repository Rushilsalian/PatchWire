import { randomUUID } from "node:crypto";
import { Pool, type PoolClient } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;

const ALL_PRODUCT_TABLES = [
  "noesis_patchwire_users",
  "noesis_patchwire_orgs",
  "noesis_patchwire_memberships",
  "noesis_patchwire_auth_otps",
  "noesis_patchwire_sessions",
  "noesis_patchwire_audit_log",
  "noesis_patchwire_vendors",
  "noesis_patchwire_spec_snapshots",
  "noesis_patchwire_changes",
  "noesis_patchwire_doc_chunks",
  "noesis_patchwire_installations",
  "noesis_patchwire_repos",
  "noesis_patchwire_repo_vendors",
  "noesis_patchwire_scans",
  "noesis_patchwire_fix_runs",
  "noesis_patchwire_pull_requests"
] as const;

const TENANT_TABLES = [
  "noesis_patchwire_orgs",
  "noesis_patchwire_memberships",
  "noesis_patchwire_sessions",
  "noesis_patchwire_audit_log",
  "noesis_patchwire_installations",
  "noesis_patchwire_repos",
  "noesis_patchwire_repo_vendors",
  "noesis_patchwire_scans",
  "noesis_patchwire_fix_runs",
  "noesis_patchwire_pull_requests"
] as const;

const GLOBAL_TABLES = [
  "noesis_patchwire_vendors",
  "noesis_patchwire_spec_snapshots",
  "noesis_patchwire_changes",
  "noesis_patchwire_doc_chunks"
] as const;

interface SeededIds {
  orgA: string;
  orgB: string;
  userA: string;
  userB: string;
  sessionA: string;
  sessionB: string;
  installA: string;
  installB: string;
  repoA: string;
  repoB: string;
  vendor1: string;
  vendor2: string;
  snapshot1: string;
  snapshot2: string;
  change1: string;
  docChunk1: string;
  scanA: string;
  scanB: string;
  fixA: string;
  fixB: string;
  prA: string;
  prB: string;
  otpId: string;
  auditA: string;
  auditB: string;
}

function zeroVector384(): string {
  return `[${Array.from({ length: 384 }, () => "0").join(",")}]`;
}

async function expectQueryRejected(
  client: PoolClient,
  sql: string,
  params: readonly unknown[] = []
): Promise<void> {
  await client.query("SAVEPOINT sp_reject_check");
  let rejected = false;
  try {
    await client.query(sql, [...params]);
  } catch {
    rejected = true;
  } finally {
    await client.query("ROLLBACK TO SAVEPOINT sp_reject_check");
    await client.query("RELEASE SAVEPOINT sp_reject_check");
  }
  expect(rejected, `Expected query to be rejected: ${sql}`).toBe(true);
}

async function expectRejectedOrZeroRows(
  client: PoolClient,
  sql: string,
  params: readonly unknown[] = []
): Promise<void> {
  await client.query("SAVEPOINT sp_zero_or_reject");
  try {
    const res = await client.query(sql, [...params]);
    expect(res.rowCount ?? 0, `Expected 0 rows or rejection for: ${sql}`).toBe(0);
  } catch {
    // Permission denied / RLS rejection is expected
  } finally {
    await client.query("ROLLBACK TO SAVEPOINT sp_zero_or_reject");
    await client.query("RELEASE SAVEPOINT sp_zero_or_reject");
  }
}

describe("Phase 1 RLS & Role Isolation", () => {
  let pool: Pool;
  let seeded: SeededIds | null = null;
  const runTag = randomUUID().slice(0, 8);

  async function withRoleTx<T>(
    role: "noesis_app" | "anon" | "authenticated",
    settings: { orgId?: string | null; userId?: string | null },
    fn: (client: PoolClient) => Promise<T>
  ): Promise<T> {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(`SET LOCAL ROLE ${role}`);
      if (settings.userId !== undefined) {
        await client.query("SELECT set_config('app.user_id', $1, true)", [settings.userId ?? ""]);
      }
      if (settings.orgId !== undefined) {
        await client.query("SELECT set_config('app.org_id', $1, true)", [settings.orgId ?? ""]);
      }
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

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

    try {
      await pool.query("SELECT 1");
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(
        `RLS tests cannot connect to TEST_DATABASE_URL (${TEST_DATABASE_URL}). Refusing to skip: ${message}`
      );
    }

    const ids: SeededIds = {
      orgA: randomUUID(),
      orgB: randomUUID(),
      userA: randomUUID(),
      userB: randomUUID(),
      sessionA: randomUUID(),
      sessionB: randomUUID(),
      installA: randomUUID(),
      installB: randomUUID(),
      repoA: randomUUID(),
      repoB: randomUUID(),
      vendor1: randomUUID(),
      vendor2: randomUUID(),
      snapshot1: randomUUID(),
      snapshot2: randomUUID(),
      change1: randomUUID(),
      docChunk1: randomUUID(),
      scanA: randomUUID(),
      scanB: randomUUID(),
      fixA: randomUUID(),
      fixB: randomUUID(),
      prA: randomUUID(),
      prB: randomUUID(),
      otpId: randomUUID(),
      auditA: "",
      auditB: ""
    };

    const ghBase = Math.floor(Math.random() * 1_000_000_000) + 10_000;
    const client = await pool.connect();
    try {
      await client.query("BEGIN");

      await client.query(
        `INSERT INTO noesis_patchwire_users (id, email, name, status)
         VALUES ($1, $2, 'Alice A', 'active'), ($3, $4, 'Bob B', 'active')`,
        [ids.userA, `alice-${runTag}@example.com`, ids.userB, `bob-${runTag}@example.com`]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_orgs (id, name, slug, plan)
         VALUES ($1, 'Org A', $2, 'free'), ($3, 'Org B', $4, 'team')`,
        [ids.orgA, `org-a-${runTag}`, ids.orgB, `org-b-${runTag}`]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_memberships (org_id, user_id, role)
         VALUES ($1, $2, 'owner'), ($3, $4, 'owner')`,
        [ids.orgA, ids.userA, ids.orgB, ids.userB]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_sessions
          (id, user_id, org_id, family_id, refresh_hash, expires_at)
         VALUES
          ($1, $2, $3, $4, $5, now() + interval '30 days'),
          ($6, $7, $8, $9, $10, now() + interval '30 days')`,
        [
          ids.sessionA,
          ids.userA,
          ids.orgA,
          randomUUID(),
          `hash-a-${runTag}`,
          ids.sessionB,
          ids.userB,
          ids.orgB,
          randomUUID(),
          `hash-b-${runTag}`
        ]
      );

      const auditARes = await client.query<{ id: string }>(
        `INSERT INTO noesis_patchwire_audit_log (org_id, actor_user_id, action, target_type, target_id)
         VALUES ($1, $2, 'auth.otp.verified', 'user', $2) RETURNING id::text`,
        [ids.orgA, ids.userA]
      );
      const auditBRes = await client.query<{ id: string }>(
        `INSERT INTO noesis_patchwire_audit_log (org_id, actor_user_id, action, target_type, target_id)
         VALUES ($1, $2, 'auth.otp.verified', 'user', $2) RETURNING id::text`,
        [ids.orgB, ids.userB]
      );
      ids.auditA = auditARes.rows[0]?.id ?? "";
      ids.auditB = auditBRes.rows[0]?.id ?? "";

      await client.query(
        `INSERT INTO noesis_patchwire_auth_otps (id, email, purpose, code_hash, expires_at)
         VALUES ($1, $2, 'login', $3, now() + interval '10 minutes')`,
        [ids.otpId, `otp-${runTag}@example.com`, `otp-hash-${runTag}`]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_vendors (id, slug, name, spec_format)
         VALUES
          ($1, $2, 'Stripe Test', 'openapi'),
          ($3, $4, 'Twilio Test', 'openapi')`,
        [ids.vendor1, `stripe-${runTag}`, ids.vendor2, `twilio-${runTag}`]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_spec_snapshots (id, vendor_id, version_label, content_hash, storage_path)
         VALUES
          ($1, $2, 'v1', $3, $4),
          ($5, $2, 'v2', $6, $7)`,
        [
          ids.snapshot1,
          ids.vendor1,
          `snap1-${runTag}`,
          `specs/${runTag}/v1.json`,
          ids.snapshot2,
          `snap2-${runTag}`,
          `specs/${runTag}/v2.json`
        ]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_changes
          (id, vendor_id, from_snapshot_id, to_snapshot_id, kind, method, path, operation_id)
         VALUES ($1, $2, $3, $4, 'breaking', 'POST', '/v1/charges', 'createCharge')`,
        [ids.change1, ids.vendor1, ids.snapshot1, ids.snapshot2]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_doc_chunks
          (id, vendor_id, change_id, source_url, content, embedding)
         VALUES ($1, $2, $3, 'https://example.com/changelog', 'Breaking change note', $4::vector)`,
        [ids.docChunk1, ids.vendor1, ids.change1, zeroVector384()]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_installations (id, org_id, github_installation_id, account_login)
         VALUES ($1, $2, $3, 'org-a-gh'), ($4, $5, $6, 'org-b-gh')`,
        [ids.installA, ids.orgA, ghBase + 1, ids.installB, ids.orgB, ghBase + 2]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_repos
          (id, org_id, installation_id, github_repo_id, full_name)
         VALUES
          ($1, $2, $3, $4, 'org-a/app'),
          ($5, $6, $7, $8, 'org-b/app')`,
        [ids.repoA, ids.orgA, ids.installA, ghBase + 11, ids.repoB, ids.orgB, ids.installB, ghBase + 12]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_repo_vendors (repo_id, vendor_id, detected_via, sdk_package)
         VALUES
          ($1, $2, 'sdk_import', 'stripe'),
          ($3, $2, 'sdk_import', 'stripe')`,
        [ids.repoA, ids.vendor1, ids.repoB]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_scans (id, org_id, repo_id, change_id, status)
         VALUES ($1, $2, $3, $4, 'done'), ($5, $6, $7, $4, 'done')`,
        [ids.scanA, ids.orgA, ids.repoA, ids.change1, ids.scanB, ids.orgB, ids.repoB]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_fix_runs (id, org_id, scan_id, status)
         VALUES ($1, $2, $3, 'verified'), ($4, $5, $6, 'verified')`,
        [ids.fixA, ids.orgA, ids.scanA, ids.fixB, ids.orgB, ids.scanB]
      );

      await client.query(
        `INSERT INTO noesis_patchwire_pull_requests
          (id, org_id, fix_run_id, repo_id, github_pr_number, url)
         VALUES
          ($1, $2, $3, $4, 1, 'https://github.com/org-a/app/pull/1'),
          ($5, $6, $7, $8, 1, 'https://github.com/org-b/app/pull/1')`,
        [ids.prA, ids.orgA, ids.fixA, ids.repoA, ids.prB, ids.orgB, ids.fixB, ids.repoB]
      );

      await client.query("COMMIT");
      seeded = ids;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  });

  afterAll(async () => {
    if (seeded) {
      const client = await pool.connect().catch(() => null);
      if (client) {
        try {
          await client.query("BEGIN");
          await client.query("DELETE FROM noesis_patchwire_pull_requests WHERE id = ANY($1::uuid[])", [
            [seeded.prA, seeded.prB]
          ]);
          await client.query("DELETE FROM noesis_patchwire_fix_runs WHERE id = ANY($1::uuid[])", [
            [seeded.fixA, seeded.fixB]
          ]);
          await client.query("DELETE FROM noesis_patchwire_scans WHERE id = ANY($1::uuid[])", [
            [seeded.scanA, seeded.scanB]
          ]);
          await client.query("DELETE FROM noesis_patchwire_doc_chunks WHERE id = $1", [seeded.docChunk1]);
          await client.query("DELETE FROM noesis_patchwire_changes WHERE id = $1", [seeded.change1]);
          await client.query("DELETE FROM noesis_patchwire_spec_snapshots WHERE id = ANY($1::uuid[])", [
            [seeded.snapshot1, seeded.snapshot2]
          ]);
          await client.query("DELETE FROM noesis_patchwire_vendors WHERE id = ANY($1::uuid[])", [
            [seeded.vendor1, seeded.vendor2]
          ]);
          await client.query("DELETE FROM noesis_patchwire_auth_otps WHERE id = $1", [seeded.otpId]);
          await client.query("DELETE FROM noesis_patchwire_audit_log WHERE org_id = ANY($1::uuid[])", [
            [seeded.orgA, seeded.orgB]
          ]);
          await client.query("DELETE FROM noesis_patchwire_orgs WHERE id = ANY($1::uuid[])", [
            [seeded.orgA, seeded.orgB]
          ]);
          await client.query("DELETE FROM noesis_patchwire_users WHERE id = ANY($1::uuid[])", [
            [seeded.userA, seeded.userB]
          ]);
          await client.query("COMMIT");
        } catch {
          await client.query("ROLLBACK").catch(() => undefined);
        } finally {
          client.release();
        }
      }
    }
    await pool?.end().catch(() => undefined);
  });

  it("defines noesis_app and noesis_worker roles with rolbypassrls = false and rolsuper = false", async () => {
    const res = await pool.query<{
      rolname: string;
      rolbypassrls: boolean;
      rolsuper: boolean;
    }>(
      `SELECT rolname, rolbypassrls, rolsuper
       FROM pg_roles
       WHERE rolname IN ('noesis_app', 'noesis_worker')
       ORDER BY rolname`
    );

    expect(res.rows.map((r) => r.rolname)).toEqual(["noesis_app", "noesis_worker"]);
    for (const row of res.rows) {
      expect(row.rolbypassrls).toBe(false);
      expect(row.rolsuper).toBe(false);
    }
  });

  it("enables and forces RLS on every noesis_patchwire_* table in pg_class", async () => {
    const res = await pool.query<{
      relname: string;
      relrowsecurity: boolean;
      relforcerowsecurity: boolean;
    }>(
      `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'public'
         AND c.relkind = 'r'
         AND c.relname LIKE 'noesis_patchwire\\_%'
       ORDER BY c.relname`
    );

    const foundNames = res.rows.map((r) => r.relname);
    for (const expectedTable of ALL_PRODUCT_TABLES) {
      expect(foundNames).toContain(expectedTable);
    }
    expect(res.rows.length).toBeGreaterThanOrEqual(ALL_PRODUCT_TABLES.length);

    for (const row of res.rows) {
      expect(row.relrowsecurity, `${row.relname} must have relrowsecurity=true`).toBe(true);
      expect(row.relforcerowsecurity, `${row.relname} must have relforcerowsecurity=true`).toBe(true);
    }
  });

  it("denies anon and authenticated roles from reading or writing any noesis_patchwire_* table", async () => {
    const rolesRes = await pool.query<{ rolname: string }>(
      `SELECT rolname FROM pg_roles WHERE rolname IN ('anon', 'authenticated') ORDER BY rolname`
    );
    expect(rolesRes.rows.map((r) => r.rolname)).toEqual(["anon", "authenticated"]);

    for (const role of ["anon", "authenticated"] as const) {
      await withRoleTx(role, {}, async (client) => {
        for (const table of ALL_PRODUCT_TABLES) {
          await expectQueryRejected(client, `SELECT 1 FROM ${table} LIMIT 1`);
          await expectQueryRejected(client, `DELETE FROM ${table}`);
        }
      });

      const privRes = await pool.query<{
        table_name: string;
        can_select: boolean;
        can_insert: boolean;
        can_update: boolean;
        can_delete: boolean;
      }>(
        `SELECT
           t.table_name,
           has_table_privilege($1, format('public.%I', t.table_name), 'SELECT') AS can_select,
           has_table_privilege($1, format('public.%I', t.table_name), 'INSERT') AS can_insert,
           has_table_privilege($1, format('public.%I', t.table_name), 'UPDATE') AS can_update,
           has_table_privilege($1, format('public.%I', t.table_name), 'DELETE') AS can_delete
         FROM unnest($2::text[]) AS t(table_name)`,
        [role, [...ALL_PRODUCT_TABLES]]
      );

      for (const row of privRes.rows) {
        expect(row.can_select, `${role} SELECT on ${row.table_name}`).toBe(false);
        expect(row.can_insert, `${role} INSERT on ${row.table_name}`).toBe(false);
        expect(row.can_update, `${role} UPDATE on ${row.table_name}`).toBe(false);
        expect(row.can_delete, `${role} DELETE on ${row.table_name}`).toBe(false);
      }
    }
  });

  it("returns zero rows on all tenant tables when app.org_id is missing or empty under noesis_app", async () => {
    for (const orgSetting of [undefined, ""]) {
      await withRoleTx(
        "noesis_app",
        orgSetting === undefined ? {} : { orgId: orgSetting, userId: "" },
        async (client) => {
          for (const table of TENANT_TABLES) {
            const res = await client.query(`SELECT * FROM ${table}`);
            expect(res.rowCount, `${table} with org_id=${String(orgSetting)}`).toBe(0);
          }
        }
      );
    }
  });

  it("scopes SELECT to Org A and prevents SELECT/INSERT/UPDATE/DELETE of Org B rows on every tenant table", async () => {
    if (!seeded) throw new Error("Seeded IDs unavailable");
    const ids = seeded;

    await withRoleTx("noesis_app", { orgId: ids.orgA, userId: ids.userA }, async (client) => {
      // 1. orgs
      const orgRows = await client.query<{ id: string }>("SELECT id FROM noesis_patchwire_orgs");
      expect(orgRows.rows.map((r) => r.id)).toEqual([ids.orgA]);
      await expectQueryRejected(
        client,
        "INSERT INTO noesis_patchwire_orgs (id, name, slug) VALUES ($1, 'Forged Org', $2)",
        [randomUUID(), `forged-${runTag}`]
      );
      const orgUpd = await client.query(
        "UPDATE noesis_patchwire_orgs SET name = 'Hacked' WHERE id = $1 RETURNING id",
        [ids.orgB]
      );
      expect(orgUpd.rowCount).toBe(0);
      const orgDel = await client.query(
        "DELETE FROM noesis_patchwire_orgs WHERE id = $1 RETURNING id",
        [ids.orgB]
      );
      expect(orgDel.rowCount).toBe(0);

      // 2. memberships
      const memRows = await client.query<{ org_id: string }>(
        "SELECT org_id FROM noesis_patchwire_memberships"
      );
      expect(memRows.rows.map((r) => r.org_id)).toEqual([ids.orgA]);
      await expectQueryRejected(
        client,
        "INSERT INTO noesis_patchwire_memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')",
        [ids.orgB, ids.userA]
      );
      const memUpd = await client.query(
        "UPDATE noesis_patchwire_memberships SET role = 'viewer' WHERE org_id = $1 RETURNING org_id",
        [ids.orgB]
      );
      expect(memUpd.rowCount).toBe(0);
      const memDel = await client.query(
        "DELETE FROM noesis_patchwire_memberships WHERE org_id = $1 RETURNING org_id",
        [ids.orgB]
      );
      expect(memDel.rowCount).toBe(0);

      // 3. sessions
      const sessRows = await client.query<{ id: string }>("SELECT id FROM noesis_patchwire_sessions");
      expect(sessRows.rows.map((r) => r.id)).toEqual([ids.sessionA]);
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_sessions
          (id, user_id, org_id, family_id, refresh_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + interval '1 day')`,
        [randomUUID(), ids.userB, ids.orgB, randomUUID(), `forged-hash-${runTag}`]
      );
      const sessUpd = await client.query(
        "UPDATE noesis_patchwire_sessions SET revoked_at = now() WHERE id = $1 RETURNING id",
        [ids.sessionB]
      );
      expect(sessUpd.rowCount).toBe(0);
      const sessDel = await client.query(
        "DELETE FROM noesis_patchwire_sessions WHERE id = $1 RETURNING id",
        [ids.sessionB]
      );
      expect(sessDel.rowCount).toBe(0);

      // 4. audit_log
      const auditRows = await client.query<{ org_id: string }>(
        "SELECT org_id FROM noesis_patchwire_audit_log"
      );
      expect(auditRows.rows.length).toBeGreaterThanOrEqual(1);
      expect(auditRows.rows.every((r) => r.org_id === ids.orgA)).toBe(true);
      await expectQueryRejected(
        client,
        "INSERT INTO noesis_patchwire_audit_log (org_id, actor_user_id, action) VALUES ($1, $2, 'forged.action')",
        [ids.orgB, ids.userB]
      );
      const auditUpd = await client.query(
        "UPDATE noesis_patchwire_audit_log SET action = 'tampered' WHERE id = $1 RETURNING id",
        [ids.auditB]
      );
      expect(auditUpd.rowCount).toBe(0);
      const auditDel = await client.query(
        "DELETE FROM noesis_patchwire_audit_log WHERE id = $1 RETURNING id",
        [ids.auditB]
      );
      expect(auditDel.rowCount).toBe(0);

      // 5. installations
      const instRows = await client.query<{ id: string }>(
        "SELECT id FROM noesis_patchwire_installations"
      );
      expect(instRows.rows.map((r) => r.id)).toEqual([ids.installA]);
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_installations (id, org_id, github_installation_id, account_login)
         VALUES ($1, $2, $3, 'evil')`,
        [randomUUID(), ids.orgB, Math.floor(Math.random() * 1_000_000) + 99_000_000]
      );
      const instUpd = await client.query(
        "UPDATE noesis_patchwire_installations SET status = 'suspended' WHERE id = $1 RETURNING id",
        [ids.installB]
      );
      expect(instUpd.rowCount).toBe(0);
      const instDel = await client.query(
        "DELETE FROM noesis_patchwire_installations WHERE id = $1 RETURNING id",
        [ids.installB]
      );
      expect(instDel.rowCount).toBe(0);

      // 6. repos
      const repoRows = await client.query<{ id: string }>("SELECT id FROM noesis_patchwire_repos");
      expect(repoRows.rows.map((r) => r.id)).toEqual([ids.repoA]);
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_repos (id, org_id, installation_id, github_repo_id, full_name)
         VALUES ($1, $2, $3, $4, 'org-b/evil')`,
        [randomUUID(), ids.orgB, ids.installB, Math.floor(Math.random() * 1_000_000) + 99_000_000]
      );
      const repoUpd = await client.query(
        "UPDATE noesis_patchwire_repos SET enabled = false WHERE id = $1 RETURNING id",
        [ids.repoB]
      );
      expect(repoUpd.rowCount).toBe(0);
      const repoDel = await client.query(
        "DELETE FROM noesis_patchwire_repos WHERE id = $1 RETURNING id",
        [ids.repoB]
      );
      expect(repoDel.rowCount).toBe(0);

      // 7. repo_vendors (scoped via repos join)
      const rvRows = await client.query<{ repo_id: string }>(
        "SELECT repo_id FROM noesis_patchwire_repo_vendors"
      );
      expect(rvRows.rows.map((r) => r.repo_id)).toEqual([ids.repoA]);
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_repo_vendors (repo_id, vendor_id, detected_via)
         VALUES ($1, $2, 'manual')`,
        [ids.repoB, ids.vendor2]
      );
      const rvUpd = await client.query(
        "UPDATE noesis_patchwire_repo_vendors SET detected_via = 'manual' WHERE repo_id = $1 RETURNING repo_id",
        [ids.repoB]
      );
      expect(rvUpd.rowCount).toBe(0);
      const rvDel = await client.query(
        "DELETE FROM noesis_patchwire_repo_vendors WHERE repo_id = $1 RETURNING repo_id",
        [ids.repoB]
      );
      expect(rvDel.rowCount).toBe(0);

      // 8. scans
      const scanRows = await client.query<{ id: string }>("SELECT id FROM noesis_patchwire_scans");
      expect(scanRows.rows.map((r) => r.id)).toEqual([ids.scanA]);
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_scans (id, org_id, repo_id, change_id, status)
         VALUES ($1, $2, $3, $4, 'queued')`,
        [randomUUID(), ids.orgB, ids.repoB, ids.change1]
      );
      const scanUpd = await client.query(
        "UPDATE noesis_patchwire_scans SET status = 'failed' WHERE id = $1 RETURNING id",
        [ids.scanB]
      );
      expect(scanUpd.rowCount).toBe(0);
      const scanDel = await client.query(
        "DELETE FROM noesis_patchwire_scans WHERE id = $1 RETURNING id",
        [ids.scanB]
      );
      expect(scanDel.rowCount).toBe(0);

      // 9. fix_runs
      const fixRows = await client.query<{ id: string }>("SELECT id FROM noesis_patchwire_fix_runs");
      expect(fixRows.rows.map((r) => r.id)).toEqual([ids.fixA]);
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_fix_runs (id, org_id, scan_id, status)
         VALUES ($1, $2, $3, 'queued')`,
        [randomUUID(), ids.orgB, ids.scanB]
      );
      const fixUpd = await client.query(
        "UPDATE noesis_patchwire_fix_runs SET status = 'failed' WHERE id = $1 RETURNING id",
        [ids.fixB]
      );
      expect(fixUpd.rowCount).toBe(0);
      const fixDel = await client.query(
        "DELETE FROM noesis_patchwire_fix_runs WHERE id = $1 RETURNING id",
        [ids.fixB]
      );
      expect(fixDel.rowCount).toBe(0);

      // 10. pull_requests
      const prRows = await client.query<{ id: string }>(
        "SELECT id FROM noesis_patchwire_pull_requests"
      );
      expect(prRows.rows.map((r) => r.id)).toEqual([ids.prA]);
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_pull_requests
          (id, org_id, fix_run_id, repo_id, github_pr_number, url)
         VALUES ($1, $2, $3, $4, 99, 'https://github.com/org-b/app/pull/99')`,
        [randomUUID(), ids.orgB, ids.fixB, ids.repoB]
      );
      const prUpd = await client.query(
        "UPDATE noesis_patchwire_pull_requests SET state = 'closed' WHERE id = $1 RETURNING id",
        [ids.prB]
      );
      expect(prUpd.rowCount).toBe(0);
      const prDel = await client.query(
        "DELETE FROM noesis_patchwire_pull_requests WHERE id = $1 RETURNING id",
        [ids.prB]
      );
      expect(prDel.rowCount).toBe(0);
    });

    // Confirm as superuser that Org B rows remain intact
    const verifyB = await pool.query<{ count: string }>(
      "SELECT count(*)::text AS count FROM noesis_patchwire_pull_requests WHERE id = $1 AND state = 'open'",
      [ids.prB]
    );
    expect(verifyB.rows[0]?.count).toBe("1");
  });

  it("allows noesis_app to read global tables and prevents INSERT/UPDATE/DELETE on them", async () => {
    if (!seeded) throw new Error("Seeded IDs unavailable");
    const ids = seeded;

    await withRoleTx("noesis_app", { orgId: ids.orgA, userId: ids.userA }, async (client) => {
      for (const table of GLOBAL_TABLES) {
        const res = await client.query(`SELECT count(*)::int AS cnt FROM ${table}`);
        expect(res.rows[0]?.cnt ?? 0).toBeGreaterThanOrEqual(1);
      }

      // vendors
      await expectQueryRejected(
        client,
        "INSERT INTO noesis_patchwire_vendors (id, slug, name) VALUES ($1, $2, 'Evil')",
        [randomUUID(), `evil-${runTag}`]
      );
      await expectRejectedOrZeroRows(
        client,
        "UPDATE noesis_patchwire_vendors SET name = 'Tampered' WHERE id = $1",
        [ids.vendor1]
      );
      await expectRejectedOrZeroRows(
        client,
        "DELETE FROM noesis_patchwire_vendors WHERE id = $1",
        [ids.vendor1]
      );

      // spec_snapshots
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_spec_snapshots (id, vendor_id, content_hash, storage_path)
         VALUES ($1, $2, $3, 'x')`,
        [randomUUID(), ids.vendor1, `evil-snap-${runTag}`]
      );
      await expectRejectedOrZeroRows(
        client,
        "UPDATE noesis_patchwire_spec_snapshots SET version_label = 'tampered' WHERE id = $1",
        [ids.snapshot1]
      );
      await expectRejectedOrZeroRows(
        client,
        "DELETE FROM noesis_patchwire_spec_snapshots WHERE id = $1",
        [ids.snapshot1]
      );

      // changes
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_changes (id, vendor_id, to_snapshot_id, kind)
         VALUES ($1, $2, $3, 'breaking')`,
        [randomUUID(), ids.vendor1, ids.snapshot2]
      );
      await expectRejectedOrZeroRows(
        client,
        "UPDATE noesis_patchwire_changes SET kind = 'additive' WHERE id = $1",
        [ids.change1]
      );
      await expectRejectedOrZeroRows(
        client,
        "DELETE FROM noesis_patchwire_changes WHERE id = $1",
        [ids.change1]
      );

      // doc_chunks
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_doc_chunks (id, vendor_id, source_url, content, embedding)
         VALUES ($1, $2, 'https://evil.test', 'x', $3::vector)`,
        [randomUUID(), ids.vendor1, zeroVector384()]
      );
      await expectRejectedOrZeroRows(
        client,
        "UPDATE noesis_patchwire_doc_chunks SET content = 'tampered' WHERE id = $1",
        [ids.docChunk1]
      );
      await expectRejectedOrZeroRows(
        client,
        "DELETE FROM noesis_patchwire_doc_chunks WHERE id = $1",
        [ids.docChunk1]
      );
    });

    const vendorVerify = await pool.query<{ name: string }>(
      "SELECT name FROM noesis_patchwire_vendors WHERE id = $1",
      [ids.vendor1]
    );
    expect(vendorVerify.rows[0]?.name).toBe("Stripe Test");
  });

  it("prevents noesis_app from directly selecting, inserting, updating, or deleting noesis_patchwire_auth_otps", async () => {
    if (!seeded) throw new Error("Seeded IDs unavailable");
    const ids = seeded;

    await withRoleTx("noesis_app", { orgId: ids.orgA, userId: ids.userA }, async (client) => {
      await expectRejectedOrZeroRows(client, "SELECT id, code_hash FROM noesis_patchwire_auth_otps");
      await expectQueryRejected(
        client,
        `INSERT INTO noesis_patchwire_auth_otps (id, email, code_hash, expires_at)
         VALUES ($1, 'evil@example.com', 'evil', now() + interval '5 minutes')`,
        [randomUUID()]
      );
      await expectRejectedOrZeroRows(
        client,
        "UPDATE noesis_patchwire_auth_otps SET attempts = 99 WHERE id = $1",
        [ids.otpId]
      );
      await expectRejectedOrZeroRows(
        client,
        "DELETE FROM noesis_patchwire_auth_otps WHERE id = $1",
        [ids.otpId]
      );
    });

    const otpCheck = await pool.query<{ attempts: number }>(
      "SELECT attempts FROM noesis_patchwire_auth_otps WHERE id = $1",
      [ids.otpId]
    );
    expect(otpCheck.rows[0]?.attempts).toBe(0);
  });
});
