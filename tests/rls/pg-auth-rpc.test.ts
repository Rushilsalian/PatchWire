import { createHash, randomUUID } from "node:crypto";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { hashOtpCode } from "../../apps/api/src/auth/otp.js";
import { PgAuthStore } from "../../apps/api/src/auth/pg-store.js";
import type { PoolClientLike, PoolLike } from "../../apps/api/src/db/tx.js";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;

function asNoesisAppPool(pool: Pool): PoolLike {
  return {
    async connect(): Promise<PoolClientLike> {
      const client = await pool.connect();
      return {
        async query<Row = Record<string, unknown>>(text: string, values?: unknown[]) {
          const res = values !== undefined ? await client.query(text, values) : await client.query(text);
          if (text.trim().toUpperCase() === "BEGIN") {
            await client.query("SET LOCAL ROLE noesis_app");
          }
          return {
            rows: res.rows as readonly Row[],
            rowCount: res.rowCount
          };
        },
        release(err?: boolean | Error) {
          client.release(err);
        }
      };
    }
  };
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

async function expectPgErrorCode(fn: () => Promise<unknown>, expectedCode: string): Promise<void> {
  let caughtCode: string | undefined;
  try {
    await fn();
  } catch (err) {
    if (err && typeof err === "object" && "code" in err) {
      caughtCode = String((err as { code: unknown }).code);
    } else {
      throw err;
    }
  }
  expect(caughtCode).toBe(expectedCode);
}

describe("Phase 1 Postgres Auth RPCs (PgAuthStore) & Composite Tenant FKs", () => {
  let pool: Pool;
  let pgStore: PgAuthStore;
  const runTag = randomUUID().slice(0, 8);
  const testPepper = `pg-rpc-pepper-${runTag}-0123456789abcdef`;
  const createdEmails: string[] = [];
  const createdOrgIds: string[] = [];
  const createdUserIds: string[] = [];
  const createdVendorIds: string[] = [];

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
        `PgAuthStore tests cannot connect to TEST_DATABASE_URL (${TEST_DATABASE_URL}). Refusing to skip: ${message}`
      );
    }

    pgStore = new PgAuthStore(asNoesisAppPool(pool));
  });

  afterAll(async () => {
    const client = await pool.connect().catch(() => null);
    if (client) {
      try {
        await client.query("BEGIN");
        if (createdEmails.length > 0) {
          const usersRes = await client.query<{ id: string }>(
            "SELECT id FROM noesis_patchwire_users WHERE email = ANY($1::text[])",
            [createdEmails]
          );
          for (const row of usersRes.rows) {
            createdUserIds.push(row.id);
          }
          await client.query("DELETE FROM noesis_patchwire_auth_otps WHERE email = ANY($1::text[])", [
            createdEmails
          ]);
        }
        if (createdUserIds.length > 0) {
          const orgsRes = await client.query<{ org_id: string }>(
            "SELECT org_id FROM noesis_patchwire_memberships WHERE user_id = ANY($1::uuid[])",
            [createdUserIds]
          );
          for (const row of orgsRes.rows) {
            createdOrgIds.push(row.org_id);
          }
          await client.query(
            "DELETE FROM noesis_patchwire_audit_log WHERE actor_user_id = ANY($1::uuid[])",
            [createdUserIds]
          );
        }
        if (createdOrgIds.length > 0) {
          await client.query("DELETE FROM noesis_patchwire_audit_log WHERE org_id = ANY($1::uuid[])", [
            createdOrgIds
          ]);
          await client.query("DELETE FROM noesis_patchwire_orgs WHERE id = ANY($1::uuid[])", [
            createdOrgIds
          ]);
        }
        if (createdUserIds.length > 0) {
          await client.query("DELETE FROM noesis_patchwire_users WHERE id = ANY($1::uuid[])", [
            createdUserIds
          ]);
        }
        if (createdVendorIds.length > 0) {
          await client.query("DELETE FROM noesis_patchwire_vendors WHERE id = ANY($1::uuid[])", [
            createdVendorIds
          ]);
        }
        await client.query("COMMIT");
      } catch {
        await client.query("ROLLBACK").catch(() => undefined);
      } finally {
        client.release();
      }
    }
    await pool?.end().catch(() => undefined);
  });

  it("enforces atomic OTP request rate limits serially and under concurrency (SEC-P1-02)", async () => {
    const email = `pg-rl-${runTag}@example.com`;
    createdEmails.push(email);
    const ip = `10.0.${Math.floor(Math.random() * 200) + 1}.${Math.floor(Math.random() * 200) + 1}`;
    const since = new Date(Date.now() - 60 * 60 * 1000);
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

    const results = await Promise.all(
      Array.from({ length: 6 }, (_, idx) =>
        pgStore.requestOtpAtomic({
          email,
          codeHash: hashOtpCode(email, `10000${idx}`, testPepper),
          ip,
          since,
          expiresAt,
          emailLimit: 3,
          ipLimit: 20
        })
      )
    );

    const allowed = results.filter((r) => r.allowed);
    const denied = results.filter((r) => !r.allowed);
    expect(allowed).toHaveLength(3);
    expect(denied).toHaveLength(3);
    for (const d of denied) {
      if (!d.allowed) {
        expect(d.reason).toBe("email_limit");
        expect(d.retryAfterSeconds).toBeGreaterThan(0);
      }
    }
  });

  it("enforces atomic 5-attempt OTP cap under concurrent verify calls (SEC-P1-01)", async () => {
    const email = `pg-cap-${runTag}@example.com`;
    createdEmails.push(email);
    const validCode = "424242";
    const validHash = hashOtpCode(email, validCode, testPepper);
    const wrongHash = hashOtpCode(email, "999999", testPepper);

    const reqRes = await pgStore.requestOtpAtomic({
      email,
      codeHash: validHash,
      ip: "10.1.1.1",
      since: new Date(Date.now() - 60 * 60 * 1000),
      expiresAt: new Date(Date.now() + 10 * 60 * 1000),
      emailLimit: 3,
      ipLimit: 20
    });
    expect(reqRes.allowed).toBe(true);

    const wrongResults = await Promise.all(
      Array.from({ length: 8 }, (_, idx) =>
        pgStore.verifyOtpAndLoginAtomic({
          email,
          codeHash: wrongHash,
          refreshHash: sha256Hex(`wrong-ref-${runTag}-${idx}`),
          userAgent: "vitest",
          ip: "10.1.1.1",
          refreshExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
          maxAttempts: 5
        })
      )
    );
    expect(wrongResults.every((r) => r === null)).toBe(true);

    const otpRow = await pool.query<{ attempts: number }>(
      "SELECT attempts FROM noesis_patchwire_auth_otps WHERE email = $1 ORDER BY created_at DESC LIMIT 1",
      [email]
    );
    expect(otpRow.rows[0]?.attempts).toBe(5);

    const validAfterCap = await pgStore.verifyOtpAndLoginAtomic({
      email,
      codeHash: validHash,
      refreshHash: sha256Hex(`valid-after-cap-${runTag}`),
      userAgent: "vitest",
      ip: "10.1.1.1",
      refreshExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      maxAttempts: 5
    });
    expect(validAfterCap).toBeNull();
  });

  it("supports login, live role/status checks, refresh rotation, reuse family revocation, logout by refresh hash, and delivery failure", async () => {
    const email = `pg-flow-${runTag}@example.com`;
    createdEmails.push(email);
    const code1 = "135790";
    const hash1 = hashOtpCode(email, code1, testPepper);

    const req1 = await pgStore.requestOtpAtomic({
      email,
      codeHash: hash1,
      ip: "10.2.2.2",
      since: new Date(Date.now() - 60 * 60 * 1000),
      expiresAt: new Date(Date.now() + 10 * 60 * 1000),
      emailLimit: 3,
      ipLimit: 20
    });
    expect(req1.allowed).toBe(true);

    const refresh1 = sha256Hex(`refresh-1-${runTag}`);
    const login = await pgStore.verifyOtpAndLoginAtomic({
      email,
      codeHash: hash1,
      refreshHash: refresh1,
      userAgent: "vitest",
      ip: "10.2.2.2",
      refreshExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      maxAttempts: 5
    });
    expect(login).not.toBeNull();
    if (!login) throw new Error("Expected login result");

    expect(login.org.role).toBe("owner");

    // Live role downgrade + disabled user check (SEC-P1-04)
    expect(await pgStore.getActiveSessionRole(login.sessionId, login.user.id, login.org.id)).toEqual({
      active: true,
      role: "owner"
    });

    await pool.query(
      "UPDATE noesis_patchwire_memberships SET role = 'viewer' WHERE org_id = $1 AND user_id = $2",
      [login.org.id, login.user.id]
    );
    expect(await pgStore.getActiveSessionRole(login.sessionId, login.user.id, login.org.id)).toEqual({
      active: true,
      role: "viewer"
    });

    await pool.query("UPDATE noesis_patchwire_users SET status = 'disabled' WHERE id = $1", [
      login.user.id
    ]);
    expect(await pgStore.getActiveSessionRole(login.sessionId, login.user.id, login.org.id)).toEqual({
      active: false
    });

    await pool.query("UPDATE noesis_patchwire_users SET status = 'active' WHERE id = $1", [
      login.user.id
    ]);

    // Refresh rotation + reuse detection
    const refresh2 = sha256Hex(`refresh-2-${runTag}`);
    const rotated = await pgStore.rotateSession({
      refreshHash: refresh1,
      newRefreshHash: refresh2,
      newExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      userAgent: "vitest",
      ip: "10.2.2.2"
    });
    expect(rotated.status).toBe("rotated");
    if (rotated.status !== "rotated") throw new Error("Expected rotated status");
    expect(rotated.role).toBe("viewer");

    const reuse = await pgStore.rotateSession({
      refreshHash: refresh1,
      newRefreshHash: sha256Hex(`refresh-3-${runTag}`),
      newExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      userAgent: "vitest",
      ip: "10.2.2.2"
    });
    expect(reuse).toEqual({
      status: "reuse_detected",
      familyId: login.familyId,
      userId: login.user.id,
      orgId: login.org.id
    });

    const afterReuse = await pgStore.rotateSession({
      refreshHash: refresh2,
      newRefreshHash: sha256Hex(`refresh-4-${runTag}`),
      newExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      userAgent: "vitest",
      ip: "10.2.2.2"
    });
    expect(afterReuse).toEqual({ status: "invalid" });

    // Logout via refresh hash (SEC-P1-05)
    const code2 = "246810";
    const hash2 = hashOtpCode(email, code2, testPepper);
    await pgStore.requestOtpAtomic({
      email,
      codeHash: hash2,
      ip: "10.2.2.2",
      since: new Date(Date.now() - 60 * 60 * 1000),
      expiresAt: new Date(Date.now() + 10 * 60 * 1000),
      emailLimit: 3,
      ipLimit: 20
    });
    const refreshLogout = sha256Hex(`refresh-logout-${runTag}`);
    const login2 = await pgStore.verifyOtpAndLoginAtomic({
      email,
      codeHash: hash2,
      refreshHash: refreshLogout,
      userAgent: "vitest",
      ip: "10.2.2.2",
      refreshExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      maxAttempts: 5
    });
    expect(login2).not.toBeNull();
    if (!login2) throw new Error("Expected second login");

    expect(await pgStore.revokeSessionByRefreshHash(sha256Hex(`nonexistent-${runTag}`))).toBe(false);
    expect(await pgStore.revokeSessionByRefreshHash(refreshLogout)).toBe(true);
    expect(await pgStore.getActiveSessionRole(login2.sessionId, login2.user.id, login2.org.id)).toEqual({
      active: false
    });

    // markOtpDeliveryFailed marks OTP consumed and prevents login
    const code3 = "987654";
    const hash3 = hashOtpCode(email, code3, testPepper);
    const req3 = await pgStore.requestOtpAtomic({
      email,
      codeHash: hash3,
      ip: "10.2.2.2",
      since: new Date(Date.now() - 60 * 60 * 1000),
      expiresAt: new Date(Date.now() + 10 * 60 * 1000),
      emailLimit: 3,
      ipLimit: 20
    });
    expect(req3.allowed).toBe(true);
    if (!req3.allowed) throw new Error("Expected req3 allowed");

    await pgStore.markOtpDeliveryFailed(req3.otpId, "10.2.2.2");

    const loginAfterDeliveryFail = await pgStore.verifyOtpAndLoginAtomic({
      email,
      codeHash: hash3,
      refreshHash: sha256Hex(`refresh-fail-${runTag}`),
      userAgent: "vitest",
      ip: "10.2.2.2",
      refreshExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      maxAttempts: 5
    });
    expect(loginAfterDeliveryFail).toBeNull();
  });

  it("rejects cross-org parent UUID references via composite (org_id, id) foreign keys (SEC-P1-08)", async () => {
    const orgA = randomUUID();
    const orgB = randomUUID();
    const installA = randomUUID();
    const repoA = randomUUID();
    const scanA = randomUUID();
    const fixA = randomUUID();
    const vendorId = randomUUID();
    const snapshotId = randomUUID();
    const changeId = randomUUID();
    const ghBase = Math.floor(Math.random() * 1_000_000_000) + 50_000;

    createdOrgIds.push(orgA, orgB);
    createdVendorIds.push(vendorId);

    await pool.query(
      `INSERT INTO noesis_patchwire_orgs (id, name, slug, plan)
       VALUES ($1, 'FK Org A', $2, 'free'), ($3, 'FK Org B', $4, 'free')`,
      [orgA, `fk-org-a-${runTag}`, orgB, `fk-org-b-${runTag}`]
    );

    await pool.query(
      `INSERT INTO noesis_patchwire_vendors (id, slug, name, spec_format)
       VALUES ($1, $2, 'FK Vendor', 'openapi')`,
      [vendorId, `fk-vendor-${runTag}`]
    );
    await pool.query(
      `INSERT INTO noesis_patchwire_spec_snapshots (id, vendor_id, content_hash, storage_path)
       VALUES ($1, $2, $3, 'specs/fk.json')`,
      [snapshotId, vendorId, `fk-snap-${runTag}`]
    );
    await pool.query(
      `INSERT INTO noesis_patchwire_changes (id, vendor_id, to_snapshot_id, kind)
       VALUES ($1, $2, $3, 'breaking')`,
      [changeId, vendorId, snapshotId]
    );

    await pool.query(
      `INSERT INTO noesis_patchwire_installations (id, org_id, github_installation_id, account_login)
       VALUES ($1, $2, $3, 'fk-org-a')`,
      [installA, orgA, ghBase + 1]
    );
    await pool.query(
      `INSERT INTO noesis_patchwire_repos (id, org_id, installation_id, github_repo_id, full_name)
       VALUES ($1, $2, $3, $4, 'fk-org-a/repo')`,
      [repoA, orgA, installA, ghBase + 2]
    );
    await pool.query(
      `INSERT INTO noesis_patchwire_scans (id, org_id, repo_id, change_id, status)
       VALUES ($1, $2, $3, $4, 'done')`,
      [scanA, orgA, repoA, changeId]
    );
    await pool.query(
      `INSERT INTO noesis_patchwire_fix_runs (id, org_id, scan_id, status)
       VALUES ($1, $2, $3, 'verified')`,
      [fixA, orgA, scanA]
    );

    // Cross-org installation_id on repos
    await expectPgErrorCode(
      () =>
        pool.query(
          `INSERT INTO noesis_patchwire_repos (id, org_id, installation_id, github_repo_id, full_name)
           VALUES ($1, $2, $3, $4, 'fk-org-b/cross')`,
          [randomUUID(), orgB, installA, ghBase + 3]
        ),
      "23503"
    );

    // Cross-org repo_id on scans
    await expectPgErrorCode(
      () =>
        pool.query(
          `INSERT INTO noesis_patchwire_scans (id, org_id, repo_id, change_id, status)
           VALUES ($1, $2, $3, $4, 'queued')`,
          [randomUUID(), orgB, repoA, changeId]
        ),
      "23503"
    );

    // Cross-org scan_id on fix_runs
    await expectPgErrorCode(
      () =>
        pool.query(
          `INSERT INTO noesis_patchwire_fix_runs (id, org_id, scan_id, status)
           VALUES ($1, $2, $3, 'queued')`,
          [randomUUID(), orgB, scanA]
        ),
      "23503"
    );

    // Cross-org fix_run_id / repo_id on pull_requests
    await expectPgErrorCode(
      () =>
        pool.query(
          `INSERT INTO noesis_patchwire_pull_requests
            (id, org_id, fix_run_id, repo_id, github_pr_number, url)
           VALUES ($1, $2, $3, $4, 1, 'https://github.com/fk-org-b/cross/pull/1')`,
          [randomUUID(), orgB, fixA, repoA]
        ),
      "23503"
    );
  });
});
