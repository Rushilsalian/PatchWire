import crypto from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { VendorChangesResponse, VendorListResponse } from "@patchwire/shared";
import { createApp } from "../app.js";
import { signAccessToken } from "../auth/jwt.js";
import { InMemoryAuthStore } from "../auth/store.js";
import type { ApiConfig } from "../config.js";
import { InMemoryVendorStore, PgVendorStore } from "./vendors.js";
import type { PoolLike } from "../db/tx.js";

function makeTestConfig(): ApiConfig {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  return {
    nodeEnv: "test",
    apiPort: 3001,
    webOrigin: "https://app.patchwire.test",
    databaseUrl: "postgresql://noesis_app:test@localhost:5432/postgres",
    otpPepper: "unit-test-pepper-0123456789abcdef",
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

describe("Vendor API routes (/v1/vendors)", () => {
  const config = makeTestConfig();
  const authStore = new InMemoryAuthStore();
  const vendorStore = new InMemoryVendorStore();
  let server: Server;
  let baseUrl = "";
  let viewerToken = "";

  beforeAll(async () => {
    const seeded = authStore.seedUser({ email: "viewer@example.com", role: "viewer" });
    const session = await authStore.createOtp({
      email: seeded.user.email,
      codeHash: "a".repeat(64),
      ip: "127.0.0.1",
      expiresAt: new Date(Date.now() + 600_000)
    });
    const login = await authStore.consumeOtpAndLogin({
      otpId: session.otpId,
      email: seeded.user.email,
      refreshHash: "r".repeat(64),
      refreshExpiresAt: new Date(Date.now() + 86_400_000),
      userAgent: "vitest",
      ip: "127.0.0.1"
    });
    if (!login) throw new Error("Failed to seed viewer session");

    const signed = await signAccessToken(
      {
        sub: login.user.id,
        org: login.org.id,
        role: "viewer",
        sid: login.sessionId
      },
      config.jwtPrivateKey
    );
    viewerToken = signed.token;

    const stripeId = crypto.randomUUID();
    const snapId = crypto.randomUUID();
    vendorStore.addVendor({
      id: stripeId,
      slug: "stripe",
      name: "Stripe",
      specUrl: "https://raw.githubusercontent.com/stripe/openapi/master/latest/spec3.json",
      changelogUrl: "https://stripe.com/docs/changelog",
      specFormat: "openapi",
      pollIntervalMin: 30,
      etag: '"etag-1"',
      lastPolledAt: "2026-12-07T10:00:00.000Z"
    });
    vendorStore.addSnapshot({
      id: snapId,
      vendorId: stripeId,
      versionLabel: "2026-12-01",
      contentHash: "hash-1",
      storagePath: "stripe/hash-1.json",
      fetchedAt: "2026-12-07T10:00:00.000Z"
    });
    vendorStore.addChange({
      id: crypto.randomUUID(),
      vendorId: stripeId,
      fromSnapshotId: null,
      toSnapshotId: snapId,
      kind: "breaking",
      method: "POST",
      path: "/v1/charges",
      operationId: "PostCharges",
      detail: {
        source: "openapi",
        reason: "required_parameter_added",
        summary: "Added required parameter 'confirm'"
      },
      detectedAt: "2026-12-07T09:00:00.000Z"
    });
    vendorStore.addChange({
      id: crypto.randomUUID(),
      vendorId: stripeId,
      fromSnapshotId: null,
      toSnapshotId: snapId,
      kind: "additive",
      method: "GET",
      path: "/v1/customers",
      operationId: "GetCustomers",
      detail: {
        source: "openapi",
        reason: "optional_parameter_added",
        summary: "Added optional query parameter 'expand'"
      },
      detectedAt: "2026-12-07T11:00:00.000Z"
    });

    const app = createApp({
      config,
      authStore,
      vendorStore,
      mailer: { sendMail: async () => undefined }
    });
    server = createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve()))
    );
  });

  it("requires authentication and lists vendors for viewer role", async () => {
    const unauth = await fetch(`${baseUrl}/v1/vendors`);
    expect(unauth.status).toBe(401);

    const res = await fetch(`${baseUrl}/v1/vendors`, {
      headers: { authorization: `Bearer ${viewerToken}` }
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as VendorListResponse;
    expect(body.vendors).toHaveLength(1);
    expect(body.vendors[0]?.slug).toBe("stripe");
    expect(body.vendors[0]?.latestSnapshot?.versionLabel).toBe("2026-12-01");
  });

  it("filters changes by kind and since, and returns 404 for unknown vendors", async () => {
    const notFound = await fetch(`${baseUrl}/v1/vendors/unknown/changes`, {
      headers: { authorization: `Bearer ${viewerToken}` }
    });
    expect(notFound.status).toBe(404);

    const badSince = await fetch(`${baseUrl}/v1/vendors/stripe/changes?since=not-a-date`, {
      headers: { authorization: `Bearer ${viewerToken}` }
    });
    expect(badSince.status).toBe(400);

    const breakingOnly = await fetch(`${baseUrl}/v1/vendors/stripe/changes?kind=breaking`, {
      headers: { authorization: `Bearer ${viewerToken}` }
    });
    expect(breakingOnly.status).toBe(200);
    const breakingBody = (await breakingOnly.json()) as VendorChangesResponse;
    expect(breakingBody.changes).toHaveLength(1);
    expect(breakingBody.changes[0]?.kind).toBe("breaking");

    const sinceFiltered = await fetch(
      `${baseUrl}/v1/vendors/stripe/changes?since=2026-12-07T10:00:00.000Z`,
      { headers: { authorization: `Bearer ${viewerToken}` } }
    );
    expect(sinceFiltered.status).toBe(200);
    const sinceBody = (await sinceFiltered.json()) as VendorChangesResponse;
    expect(sinceBody.changes).toHaveLength(1);
    expect(sinceBody.changes[0]?.kind).toBe("additive");
  });

  it("runs PgVendorStore queries inside withOrgTx", async () => {
    const executedSql: string[] = [];
    const fakePool: PoolLike = {
      async connect() {
        return {
          async query<Row = Record<string, unknown>>(sql: string) {
            executedSql.push(sql.trim());
            return { rows: [] as readonly Row[], rowCount: 0 };
          },
          release() {
            return;
          }
        };
      }
    };
    const pgStore = new PgVendorStore(fakePool);
    await pgStore.listVendors({ userId: "u1", orgId: "o1" });
    expect(executedSql[0]).toBe("BEGIN");
    expect(executedSql[1]).toContain("set_config");
    expect(executedSql[2]).toContain("noesis_patchwire_vendors");
    expect(executedSql[3]).toBe("COMMIT");
  });
});
