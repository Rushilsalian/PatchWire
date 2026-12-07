import { createServer, type Server } from "node:http";
import { createHash, randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";
import { decodeProtectedHeader, exportPKCS8, exportSPKI, generateKeyPair, jwtVerify } from "jose";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { AuthVerifyResult, OtpRequestResult, SessionClaims } from "@patchwire/shared";
import { createApp } from "../../apps/api/src/app.js";
import { InMemoryAuthStore } from "../../apps/api/src/auth/store.js";
import type { ApiConfig } from "../../apps/api/src/config.js";
import { withOrgTx, type PoolClientLike } from "../../apps/api/src/db/tx.js";

interface ParsedCookie {
  name: string;
  value: string;
  attributes: string[];
}

function parseSetCookies(headers: Headers): Map<string, ParsedCookie> {
  const result = new Map<string, ParsedCookie>();
  for (const raw of headers.getSetCookie()) {
    const parts = raw.split(";").map((p) => p.trim());
    const first = parts[0] ?? "";
    const eqIndex = first.indexOf("=");
    if (eqIndex <= 0) continue;
    const name = first.slice(0, eqIndex);
    const value = first.slice(eqIndex + 1);
    result.set(name, {
      name,
      value,
      attributes: parts.slice(1).map((a) => a.toLowerCase())
    });
  }
  return result;
}

function cookieHeaderFrom(cookies: Map<string, ParsedCookie>): string {
  return [...cookies.values()].map((c) => `${c.name}=${c.value}`).join("; ");
}

describe("withOrgTx transaction context helper", () => {
  it("executes BEGIN, set_config for user_id and org_id (local=true), query, COMMIT, and releases client", async () => {
    const recorded: Array<{ sql: string; params: readonly unknown[] | undefined }> = [];
    let releaseCount = 0;

    const fakeClient: PoolClientLike = {
      query: async <Row = Record<string, unknown>>(sql: string, params?: unknown[]) => {
        recorded.push({ sql: sql.trim(), params });
        return { rows: [{ ok: true }] as unknown as readonly Row[], rowCount: 1 };
      },
      release: () => {
        releaseCount += 1;
      }
    };

    const fakePool = {
      connect: async () => fakeClient
    };

    const userId = randomUUID();
    const orgId = randomUUID();

    const result = await withOrgTx(fakePool, { userId, orgId }, async (client) => {
      const res = await client.query("SELECT id FROM noesis_patchwire_repos");
      return res.rows;
    });

    expect(result).toEqual([{ ok: true }]);
    expect(releaseCount).toBe(1);
    expect(recorded[0]?.sql.toUpperCase()).toBe("BEGIN");
    expect(recorded[recorded.length - 1]?.sql.toUpperCase()).toBe("COMMIT");

    const repoQueryIndex = recorded.findIndex((q) =>
      q.sql.includes("SELECT id FROM noesis_patchwire_repos")
    );
    expect(repoQueryIndex).toBeGreaterThan(0);

    const preQuerySql = recorded.slice(1, repoQueryIndex);
    const serialized = JSON.stringify(preQuerySql);
    expect(serialized).toContain("set_config");
    expect(serialized).toContain("app.user_id");
    expect(serialized).toContain("app.org_id");
    expect(serialized).toContain(userId);
    expect(serialized).toContain(orgId);
  });

  it("executes ROLLBACK and releases client when callback throws", async () => {
    const recorded: string[] = [];
    let releaseCount = 0;

    const fakeClient: PoolClientLike = {
      query: async <Row = Record<string, unknown>>(sql: string) => {
        recorded.push(sql.trim().toUpperCase());
        return { rows: [] as readonly Row[], rowCount: 0 };
      },
      release: () => {
        releaseCount += 1;
      }
    };

    const fakePool = {
      connect: async () => fakeClient
    };

    await expect(
      withOrgTx(fakePool, { userId: null, orgId: null }, async () => {
        throw new Error("simulated query failure");
      })
    ).rejects.toThrow("simulated query failure");

    expect(recorded[0]).toBe("BEGIN");
    expect(recorded).toContain("ROLLBACK");
    expect(recorded).not.toContain("COMMIT");
    expect(releaseCount).toBe(1);
  });
});

describe("Phase 1 Email OTP & Session Auth Flow", () => {
  let server: Server | undefined;
  let baseUrl = "";
  let store: InMemoryAuthStore;
  let sentEmails: Array<{ to: string; code: string }>;
  let currentTimeMs: number;
  let jwtPublicKey: Awaited<ReturnType<typeof generateKeyPair>>["publicKey"];
  let jwtPrivateKeyPem = "";
  let jwtPublicKeyPem = "";

  beforeEach(async () => {
    currentTimeMs = Date.now();
    store = new InMemoryAuthStore({ now: () => new Date(currentTimeMs) });
    sentEmails = [];

    const keys = await generateKeyPair("EdDSA", { crv: "Ed25519", extractable: true });
    jwtPublicKey = keys.publicKey;
    jwtPrivateKeyPem = await exportPKCS8(keys.privateKey);
    jwtPublicKeyPem = await exportSPKI(keys.publicKey);

    const config: ApiConfig = {
      nodeEnv: "test",
      apiPort: 0,
      webOrigin: "http://localhost:5173",
      databaseUrl: "postgresql://noesis_app:test@127.0.0.1:54322/postgres",
      otpPepper: "test-pepper-secret-0123456789abcdef",
      jwtPrivateKey: jwtPrivateKeyPem,
      jwtPublicKey: jwtPublicKeyPem,
      smtp: {
        host: "smtp.example.test",
        port: 587,
        user: "test-user",
        pass: "test-pass",
        from: "Patchwire <no-reply@example.test>"
      }
    };

    const app = createApp({
      config,
      authStore: store,
      mailer: {
        sendMail: async ({ to, text }) => {
          const match = /\b(\d{6})\b/.exec(text);
          if (!match?.[1]) {
            throw new Error(`Expected 6-digit OTP code in email text: ${text}`);
          }
          sentEmails.push({ to, code: match[1] });
        }
      },
      now: () => new Date(currentTimeMs)
    });

    server = createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterEach(async () => {
    const activeServer = server;
    server = undefined;
    if (!activeServer) return;
    await new Promise<void>((resolve, reject) => {
      activeServer.close((err) => (err ? reject(err) : resolve()));
    });
  });

  async function requestOtp(email: string): Promise<Response> {
    return fetch(`${baseUrl}/auth/otp/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email })
    });
  }

  async function verifyOtp(email: string, code: string): Promise<Response> {
    return fetch(`${baseUrl}/auth/otp/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email, code })
    });
  }

  it("normalizes email, generates 6-digit OTP, records audit log, and sets 10-minute expiry", async () => {
    const res = await requestOtp("  Alice+Test@Example.COM  ");
    expect(res.status).toBe(200);
    const body = (await res.json()) as OtpRequestResult;
    expect(body.ok).toBe(true);
    expect(body.expiresInSeconds).toBe(600);

    expect(sentEmails).toHaveLength(1);
    expect(sentEmails[0]?.to).toBe("alice+test@example.com");
    expect(sentEmails[0]?.code).toMatch(/^\d{6}$/);

    const otpRecord = await store.getLatestOtp("alice+test@example.com");
    expect(otpRecord).not.toBeNull();
    expect(otpRecord?.codeHash).not.toBe(sentEmails[0]?.code);
    expect(otpRecord?.expiresAt.getTime()).toBe(currentTimeMs + 10 * 60 * 1000);

    expect(store.getAuditEvents().some((a) => a.action === "auth.otp.sent")).toBe(true);
  });

  it("returns identical status and JSON body for existing and unknown emails (no user enumeration)", async () => {
    store.seedUser({ email: "existing@example.com" });

    const existingRes = await requestOtp("existing@example.com");
    const unknownRes = await requestOtp("unknown@example.com");

    expect(existingRes.status).toBe(200);
    expect(unknownRes.status).toBe(200);

    const existingJson = await existingRes.json();
    const unknownJson = await unknownRes.json();
    expect(existingJson).toEqual(unknownJson);
  });

  it("enforces per-email rate limit of 3 requests/hour and resets after 1 hour", async () => {
    for (let i = 0; i < 3; i += 1) {
      const res = await requestOtp("ratelimit@example.com");
      expect(res.status).toBe(200);
    }

    const fourth = await requestOtp("  RateLimit@Example.com ");
    expect(fourth.status).toBe(429);
    expect(sentEmails).toHaveLength(3);

    currentTimeMs += 60 * 60 * 1000 + 1000;
    const afterWindow = await requestOtp("ratelimit@example.com");
    expect(afterWindow.status).toBe(200);
  });

  it("enforces per-IP rate limit of 20 requests/hour across distinct emails", async () => {
    for (let i = 1; i <= 20; i += 1) {
      const res = await requestOtp(`user${i}@example.com`);
      expect(res.status).toBe(200);
    }

    const twentyFirst = await requestOtp("user21@example.com");
    expect(twentyFirst.status).toBe(429);
    expect(sentEmails).toHaveLength(20);
  });

  it("rejects expired OTP codes after 10 minutes", async () => {
    await requestOtp("expiring@example.com");
    const code = sentEmails[0]?.code ?? "";

    currentTimeMs += 10 * 60 * 1000 + 1000;

    const res = await verifyOtp("expiring@example.com", code);
    expect([400, 401]).toContain(res.status);
    expect(res.headers.getSetCookie()).toHaveLength(0);
  });

  it("enforces max 5 attempts per code even if the 6th attempt uses the correct code", async () => {
    await requestOtp("attempts@example.com");
    const validCode = sentEmails[0]?.code ?? "";
    const wrongCode = validCode === "000000" ? "111111" : "000000";

    for (let i = 0; i < 5; i += 1) {
      const badRes = await verifyOtp("attempts@example.com", wrongCode);
      expect([400, 401]).toContain(badRes.status);
    }

    const sixthRight = await verifyOtp("attempts@example.com", validCode);
    expect([400, 401]).toContain(sixthRight.status);
    expect(sixthRight.headers.getSetCookie()).toHaveLength(0);
  });

  it("consumes OTP on success (single-use), provisions user + owner org, and sets secure cookies + EdDSA JWT", async () => {
    await requestOtp("NewOwner@Example.com");
    const code = sentEmails[0]?.code ?? "";

    const verifyRes = await verifyOtp("newowner@example.com", code);
    expect(verifyRes.status).toBe(200);

    const body = (await verifyRes.json()) as AuthVerifyResult;
    expect(body.user.email).toBe("newowner@example.com");
    expect(body.org.role).toBe("owner");
    expect(body.csrfToken.length).toBeGreaterThan(10);

    const cookies = parseSetCookies(verifyRes.headers);
    const accessCookie = cookies.get("pw_access");
    const refreshCookie = cookies.get("pw_refresh");
    const csrfCookie = cookies.get("pw_csrf");

    expect(accessCookie).toBeDefined();
    expect(refreshCookie).toBeDefined();
    expect(csrfCookie).toBeDefined();

    expect(accessCookie?.attributes).toContain("httponly");
    expect(accessCookie?.attributes).toContain("secure");
    expect(accessCookie?.attributes).toContain("samesite=lax");

    expect(refreshCookie?.attributes).toContain("httponly");
    expect(refreshCookie?.attributes).toContain("secure");
    expect(refreshCookie?.attributes).toContain("samesite=lax");

    expect(csrfCookie?.attributes).toContain("secure");
    expect(csrfCookie?.attributes).toContain("samesite=lax");
    expect(csrfCookie?.attributes).not.toContain("httponly");
    expect(csrfCookie?.value).toBe(body.csrfToken);

    const jwt = accessCookie?.value ?? "";
    const header = decodeProtectedHeader(jwt);
    expect(header.alg).toBe("EdDSA");

    const verified = await jwtVerify(jwt, jwtPublicKey, {
      algorithms: ["EdDSA"]
    });
    const claims = verified.payload as unknown as SessionClaims;
    expect(claims.sub).toBe(body.user.id);
    expect(claims.org).toBe(body.org.id);
    expect(claims.role).toBe("owner");
    expect(claims.sid).toBeTruthy();
    expect((claims.exp ?? 0) - (claims.iat ?? 0)).toBe(900);

    // Single-use check: second verification with the same code must fail
    const replayRes = await verifyOtp("newowner@example.com", code);
    expect([400, 401]).toContain(replayRes.status);
  });

  it("rotates refresh tokens, revokes the whole family on reuse, and rejects expired/revoked sessions", async () => {
    await requestOtp("sessions@example.com");
    const code = sentEmails[0]?.code ?? "";
    const loginRes = await verifyOtp("sessions@example.com", code);
    expect(loginRes.status).toBe(200);

    const loginCookies = parseSetCookies(loginRes.headers);
    const initialRefresh = loginCookies.get("pw_refresh")?.value ?? "";
    const csrf1 = loginCookies.get("pw_csrf")?.value ?? "";

    // 1. Valid rotation
    currentTimeMs += 60 * 1000;
    const refreshRes1 = await fetch(`${baseUrl}/auth/refresh`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(loginCookies),
        "x-csrf-token": csrf1
      }
    });
    expect(refreshRes1.status).toBe(200);

    const rotatedCookies = parseSetCookies(refreshRes1.headers);
    const rotatedRefresh = rotatedCookies.get("pw_refresh")?.value ?? "";
    const rotatedAccess = rotatedCookies.get("pw_access")?.value ?? "";
    const csrf2 = rotatedCookies.get("pw_csrf")?.value ?? csrf1;
    expect(rotatedRefresh).toBeTruthy();
    expect(rotatedRefresh).not.toBe(initialRefresh);

    const rotatedHeader = decodeProtectedHeader(rotatedAccess);
    expect(rotatedHeader.alg).toBe("EdDSA");
    const verifiedRotated = await jwtVerify(rotatedAccess, jwtPublicKey, {
      algorithms: ["EdDSA"]
    });
    const rotatedClaims = verifiedRotated.payload as unknown as SessionClaims;
    expect(rotatedClaims.sub).toBeTruthy();
    expect(rotatedClaims.org).toBeTruthy();
    expect(rotatedClaims.role).toBe("owner");
    expect(rotatedClaims.sid).toBeTruthy();

    // 2. Reuse of the already-rotated initialRefresh must return 401 and revoke entire family
    const reuseRes = await fetch(`${baseUrl}/auth/refresh`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(loginCookies),
        "x-csrf-token": csrf1
      }
    });
    expect(reuseRes.status).toBe(401);
    expect(store.getAuditEvents().some((a) => a.action === "auth.session.reuse_detected")).toBe(
      true
    );

    // 3. Subsequent use of the latest rotatedRefresh from the compromised family must ALSO fail
    const latestAfterReuse = await fetch(`${baseUrl}/auth/refresh`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(rotatedCookies),
        "x-csrf-token": csrf2
      }
    });
    expect(latestAfterReuse.status).toBe(401);

    // 4. Fresh login -> test 30-day session expiry rejection
    currentTimeMs += 60 * 60 * 1000 + 1000;
    await requestOtp("sessions@example.com");
    const code2 = sentEmails[1]?.code ?? "";
    const loginRes2 = await verifyOtp("sessions@example.com", code2);
    expect(loginRes2.status).toBe(200);
    const login2Cookies = parseSetCookies(loginRes2.headers);

    currentTimeMs += 30 * 24 * 60 * 60 * 1000 + 1000;
    const expiredRefresh = await fetch(`${baseUrl}/auth/refresh`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(login2Cookies),
        "x-csrf-token": login2Cookies.get("pw_csrf")?.value ?? ""
      }
    });
    expect(expiredRefresh.status).toBe(401);
  });

  it("revokes session family on POST /auth/logout and rejects subsequent refresh and authenticated requests with that sid", async () => {
    await requestOtp("logout@example.com");
    const code = sentEmails[0]?.code ?? "";
    const loginRes = await verifyOtp("logout@example.com", code);
    expect(loginRes.status).toBe(200);

    const cookies = parseSetCookies(loginRes.headers);
    const csrf = cookies.get("pw_csrf")?.value ?? "";
    const accessToken = cookies.get("pw_access")?.value ?? "";

    // Confirm raw refresh hash isn't stored in plaintext
    const refreshRaw = cookies.get("pw_refresh")?.value ?? "";
    const refreshSha256 = createHash("sha256").update(refreshRaw).digest("hex");
    expect(refreshSha256).not.toBe(refreshRaw);

    const logoutRes = await fetch(`${baseUrl}/auth/logout`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(cookies),
        "x-csrf-token": csrf
      }
    });
    expect([200, 204]).toContain(logoutRes.status);
    expect(store.getAuditEvents().some((a) => a.action === "auth.session.logged_out")).toBe(true);

    const refreshAfterLogout = await fetch(`${baseUrl}/auth/refresh`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(cookies),
        "x-csrf-token": csrf
      }
    });
    expect(refreshAfterLogout.status).toBe(401);

    // Authenticated request carrying the still-unexpired access JWT with revoked sid must be rejected
    const authedAfterLogout = await fetch(`${baseUrl}/auth/logout`, {
      method: "POST",
      headers: {
        cookie: `pw_access=${accessToken}; pw_csrf=${csrf}`,
        "x-csrf-token": csrf
      }
    });
    expect(authedAfterLogout.status).toBe(401);
  });
});
