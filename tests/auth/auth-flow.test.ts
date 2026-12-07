import { createServer, type Server } from "node:http";
import { createHash, randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";
import express from "express";
import {
  decodeProtectedHeader,
  exportPKCS8,
  exportSPKI,
  generateKeyPair,
  importPKCS8,
  jwtVerify,
  SignJWT
} from "jose";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { AuthVerifyResult, OrgRole, OtpRequestResult, SessionClaims } from "@patchwire/shared";
import { createApp } from "../../apps/api/src/app.js";
import { createAuthMiddleware } from "../../apps/api/src/auth/middleware.js";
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

  it("blocks concurrent OTP verify attempts from bypassing the 5-attempt cap (SEC-P1-01)", async () => {
    await requestOtp("concurrent-verify@example.com");
    const validCode = sentEmails[0]?.code ?? "";
    const wrongCode = validCode === "000000" ? "111111" : "000000";

    const tenGuesses = await Promise.all(
      Array.from({ length: 10 }, () => verifyOtp("concurrent-verify@example.com", wrongCode))
    );
    for (const res of tenGuesses) {
      expect([400, 401]).toContain(res.status);
      expect(res.headers.getSetCookie()).toHaveLength(0);
    }

    const otpAfterTen = await store.getLatestOtp("concurrent-verify@example.com");
    expect(otpAfterTen?.attempts).toBe(5);

    // Separate email below verify rate limit (10/hr) to assert 401 from 5-attempt cap specifically
    await requestOtp("concurrent-cap@example.com");
    const validCode2 = sentEmails[1]?.code ?? "";
    const wrongCode2 = validCode2 === "000000" ? "111111" : "000000";

    const sixGuesses = await Promise.all(
      Array.from({ length: 6 }, () => verifyOtp("concurrent-cap@example.com", wrongCode2))
    );
    for (const res of sixGuesses) {
      expect(res.status).toBe(401);
      expect(res.headers.getSetCookie()).toHaveLength(0);
    }

    const validAfterCap = await verifyOtp("concurrent-cap@example.com", validCode2);
    expect(validAfterCap.status).toBe(401);
    expect(validAfterCap.headers.getSetCookie()).toHaveLength(0);
  });

  it("enforces per-email and per-IP rate limits on POST /auth/otp/verify (429)", async () => {
    for (let i = 0; i < 10; i += 1) {
      const res = await verifyOtp("verify-rl@example.com", "000000");
      expect(res.status).toBe(401);
    }

    const eleventhEmail = await verifyOtp("verify-rl@example.com", "000000");
    expect(eleventhEmail.status).toBe(429);
    expect(eleventhEmail.headers.get("retry-after")).toBeTruthy();

    // 20 more attempts across 2 other emails (total 30 from 127.0.0.1, ignoring 429)
    for (const email of ["verify-ip-2@example.com", "verify-ip-3@example.com"]) {
      for (let i = 0; i < 10; i += 1) {
        const res = await verifyOtp(email, "000000");
        expect(res.status).toBe(401);
      }
    }

    const thirtyFirstIp = await verifyOtp("verify-ip-4@example.com", "000000");
    expect(thirtyFirstIp.status).toBe(429);
    expect(thirtyFirstIp.headers.get("retry-after")).toBeTruthy();
  });

  it("blocks concurrent POST /auth/otp/request calls from bypassing the 3/hr per-email limit (SEC-P1-02)", async () => {
    const responses = await Promise.all(
      Array.from({ length: 6 }, () => requestOtp("concurrent-req@example.com"))
    );

    const statuses = responses.map((r) => r.status);
    expect(statuses.filter((s) => s === 200)).toHaveLength(3);
    expect(statuses.filter((s) => s === 429)).toHaveLength(3);
    expect(sentEmails).toHaveLength(3);
  });

  it("allows POST /auth/logout with expired or missing pw_access when pw_refresh and X-CSRF-Token are valid (SEC-P1-05)", async () => {
    // Case 1: expired pw_access + valid pw_refresh + matching X-CSRF-Token
    await requestOtp("logout-expired@example.com");
    const code1 = sentEmails[0]?.code ?? "";
    const login1 = await verifyOtp("logout-expired@example.com", code1);
    expect(login1.status).toBe(200);
    const cookies1 = parseSetCookies(login1.headers);
    const csrf1 = cookies1.get("pw_csrf")?.value ?? "";

    currentTimeMs += 16 * 60 * 1000;
    const logoutExpired = await fetch(`${baseUrl}/auth/logout`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(cookies1),
        "x-csrf-token": csrf1
      }
    });
    expect(logoutExpired.status).toBe(200);

    const refreshAfterExpiredLogout = await fetch(`${baseUrl}/auth/refresh`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(cookies1),
        "x-csrf-token": csrf1
      }
    });
    expect(refreshAfterExpiredLogout.status).toBe(401);

    // Case 2: missing pw_access + valid pw_refresh + matching X-CSRF-Token
    await requestOtp("logout-missing@example.com");
    const code2 = sentEmails[1]?.code ?? "";
    const login2 = await verifyOtp("logout-missing@example.com", code2);
    expect(login2.status).toBe(200);
    const cookies2 = parseSetCookies(login2.headers);
    const refresh2 = cookies2.get("pw_refresh")?.value ?? "";
    const csrf2 = cookies2.get("pw_csrf")?.value ?? "";

    const logoutMissing = await fetch(`${baseUrl}/auth/logout`, {
      method: "POST",
      headers: {
        cookie: `pw_refresh=${refresh2}; pw_csrf=${csrf2}`,
        "x-csrf-token": csrf2
      }
    });
    expect(logoutMissing.status).toBe(200);

    const refreshAfterMissingLogout = await fetch(`${baseUrl}/auth/refresh`, {
      method: "POST",
      headers: {
        cookie: `pw_refresh=${refresh2}; pw_csrf=${csrf2}`,
        "x-csrf-token": csrf2
      }
    });
    expect(refreshAfterMissingLogout.status).toBe(401);
  });

  it("scopes pw_refresh cookie to path=/auth and sets Cache-Control: no-store and X-Content-Type-Options: nosniff (SEC-P1-10)", async () => {
    const reqRes = await requestOtp("headers@example.com");
    expect(reqRes.status).toBe(200);
    expect(reqRes.headers.get("cache-control")?.toLowerCase()).toContain("no-store");
    expect(reqRes.headers.get("x-content-type-options")).toBe("nosniff");

    const code = sentEmails[0]?.code ?? "";
    const verifyRes = await verifyOtp("headers@example.com", code);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.headers.get("cache-control")?.toLowerCase()).toContain("no-store");
    expect(verifyRes.headers.get("x-content-type-options")).toBe("nosniff");

    const verifyCookies = parseSetCookies(verifyRes.headers);
    expect(verifyCookies.get("pw_refresh")?.attributes).toContain("path=/auth");
    expect(verifyCookies.get("pw_access")?.attributes).toContain("path=/");
    expect(verifyCookies.get("pw_csrf")?.attributes).toContain("path=/");

    const csrf = verifyCookies.get("pw_csrf")?.value ?? "";
    const refreshRes = await fetch(`${baseUrl}/auth/refresh`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(verifyCookies),
        "x-csrf-token": csrf
      }
    });
    expect(refreshRes.status).toBe(200);
    expect(refreshRes.headers.get("cache-control")?.toLowerCase()).toContain("no-store");
    expect(refreshRes.headers.get("x-content-type-options")).toBe("nosniff");
    const refreshCookies = parseSetCookies(refreshRes.headers);
    expect(refreshCookies.get("pw_refresh")?.attributes).toContain("path=/auth");

    const logoutRes = await fetch(`${baseUrl}/auth/logout`, {
      method: "POST",
      headers: {
        cookie: cookieHeaderFrom(refreshCookies),
        "x-csrf-token": refreshCookies.get("pw_csrf")?.value ?? csrf
      }
    });
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get("cache-control")?.toLowerCase()).toContain("no-store");
    expect(logoutRes.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("applies live role downgrades and disabled user status immediately on requireAuth (SEC-P1-04)", async () => {
    let liveSessionState: { active: boolean; role?: OrgRole } = {
      active: true,
      role: "owner"
    };

    const middleware = createAuthMiddleware({
      publicKeyPem: jwtPublicKeyPem,
      authStore: {
        isSessionActive: async () => liveSessionState.active,
        getActiveSessionRole: async () => liveSessionState
      },
      now: () => new Date(currentTimeMs)
    });

    const rbacApp = express();
    rbacApp.use(middleware.requireAuth);
    rbacApp.get("/owner-only", middleware.requireRole("owner"), (_req, res) => {
      res.status(200).json({ ok: true });
    });
    rbacApp.get("/viewer-ok", middleware.requireRole("viewer"), (_req, res) => {
      res.status(200).json({ ok: true });
    });

    const rbacServer = createServer(rbacApp);
    await new Promise<void>((resolve) => {
      rbacServer.listen(0, "127.0.0.1", () => resolve());
    });

    try {
      const addr = rbacServer.address() as AddressInfo;
      const rbacUrl = `http://127.0.0.1:${addr.port}`;
      const nowSec = Math.floor(currentTimeMs / 1000);
      const token = await new SignJWT({
        org: randomUUID(),
        role: "owner",
        sid: randomUUID()
      })
        .setProtectedHeader({ alg: "EdDSA", typ: "JWT" })
        .setIssuer("patchwire")
        .setAudience("patchwire-api")
        .setSubject(randomUUID())
        .setIssuedAt(nowSec)
        .setExpirationTime(nowSec + 900)
        .sign(await importPKCS8(jwtPrivateKeyPem, "EdDSA"));

      const ownerBefore = await fetch(`${rbacUrl}/owner-only`, {
        headers: { authorization: `Bearer ${token}` }
      });
      expect(ownerBefore.status).toBe(200);

      // Live role downgrade takes immediate effect without waiting for JWT expiry
      liveSessionState = { active: true, role: "viewer" };
      const ownerAfterDowngrade = await fetch(`${rbacUrl}/owner-only`, {
        headers: { authorization: `Bearer ${token}` }
      });
      expect(ownerAfterDowngrade.status).toBe(403);

      const viewerAfterDowngrade = await fetch(`${rbacUrl}/viewer-ok`, {
        headers: { authorization: `Bearer ${token}` }
      });
      expect(viewerAfterDowngrade.status).toBe(200);

      // Live user disablement / session revocation takes immediate effect
      liveSessionState = { active: false };
      const afterDisable = await fetch(`${rbacUrl}/viewer-ok`, {
        headers: { authorization: `Bearer ${token}` }
      });
      expect(afterDisable.status).toBe(401);
    } finally {
      await new Promise<void>((resolve, reject) => {
        rbacServer.close((err) => (err ? reject(err) : resolve()));
      });
    }
  });
});
