import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import type { Express } from "express";
import { SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { PATCHWIRE_APP_NAME } from "@patchwire/shared";
import {
  InMemoryAuthStore,
  PgAuthStore,
  createApp,
  createAuthMiddleware,
  createDbPool,
  createNodemailerSender,
  getApiServiceHealth,
  loadConfig,
  withOrgTx,
  withOrgTxFromRequest,
  type Mailer,
  type PoolClientLike,
  type PoolLike,
  type SendMailInput
} from "./index.js";
import { signAccessToken, verifyAccessToken } from "./auth/jwt.js";
import {
  InMemoryOtpRateLimiter,
  generateOtpCode,
  hashOtpCode,
  normalizeEmail,
  verifyOtpHash
} from "./auth/otp.js";
import {
  generateCsrfToken,
  generateRefreshToken,
  hashRefreshToken,
  parseCookies,
  verifyCsrfTokens
} from "./auth/session.js";
import { renderOtpLoginEmail } from "./mail/templates/otp-login.js";
import type { ApiConfig } from "./config.js";

function generateEd25519Keypair(): { privateKeyPem: string; publicKeyPem: string } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString()
  };
}

function createTestConfig(keys = generateEd25519Keypair()): ApiConfig {
  return {
    nodeEnv: "test",
    apiPort: 3001,
    webOrigin: "https://app.patchwire.test",
    databaseUrl: "postgresql://noesis_app:test@127.0.0.1:54322/postgres",
    otpPepper: "0123456789abcdef0123456789abcdef",
    jwtPrivateKey: keys.privateKeyPem,
    jwtPublicKey: keys.publicKeyPem,
    smtp: {
      host: "smtp.patchwire.test",
      port: 587,
      user: "smtp-user",
      pass: "smtp-secret",
      from: "Patchwire <no-reply@patchwire.test>"
    }
  };
}

function createFakeMailer(): {
  mailer: Mailer;
  sent: SendMailInput[];
  setShouldFail: (fail: boolean) => void;
} {
  const sent: SendMailInput[] = [];
  let shouldFail = false;
  return {
    mailer: {
      async sendMail(input: SendMailInput): Promise<void> {
        if (shouldFail) {
          throw new Error("SMTP connection refused");
        }
        sent.push(input);
      }
    },
    sent,
    setShouldFail(fail: boolean): void {
      shouldFail = fail;
    }
  };
}

function extractOtpCodeFromMail(mail: SendMailInput | undefined): string {
  if (!mail) {
    throw new Error("Expected sent mail entry");
  }
  const match = /\b(\d{6})\b/.exec(mail.text);
  if (!match?.[1]) {
    throw new Error("Could not extract 6-digit OTP code from email text");
  }
  return match[1];
}

function parseSetCookieHeaders(headers: string[]): Record<string, { value: string; raw: string }> {
  const parsed: Record<string, { value: string; raw: string }> = {};
  for (const raw of headers) {
    const firstPart = raw.split(";")[0];
    if (!firstPart) {
      continue;
    }
    const eqIndex = firstPart.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    const name = firstPart.slice(0, eqIndex).trim();
    const value = decodeURIComponent(firstPart.slice(eqIndex + 1).trim());
    parsed[name] = { value, raw };
  }
  return parsed;
}

function requireCookie(
  cookies: Record<string, { value: string; raw: string }>,
  name: string
): { value: string; raw: string } {
  const entry = cookies[name];
  if (!entry) {
    throw new Error(`Expected cookie ${name}`);
  }
  return entry;
}

async function withServer<T>(app: Express, fn: (baseUrl: string) => Promise<T>): Promise<T> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${address.port}`;
  try {
    return await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
}

describe("@patchwire/api", () => {
  it("reports workspace health using @patchwire/shared", () => {
    const health = getApiServiceHealth();
    expect(health.app).toBe(PATCHWIRE_APP_NAME);
    expect(health).toEqual({
      app: "patchwire",
      service: "api",
      ok: true
    });
  });

  describe("config", () => {
    it("loads and normalizes valid env config", () => {
      const keys = generateEd25519Keypair();
      const cfg = loadConfig({
        NODE_ENV: "production",
        API_PORT: "4000",
        WEB_ORIGIN: "https://patchwire.dev",
        DATABASE_URL: "postgresql://noesis_app:pw@127.0.0.1:54322/postgres",
        OTP_PEPPER: "0123456789abcdef0123456789abcdef",
        JWT_PRIVATE_KEY: keys.privateKeyPem.replace(/\n/g, "\\n"),
        JWT_PUBLIC_KEY: keys.publicKeyPem.replace(/\n/g, "\\n"),
        SMTP_HOST: "smtp.resend.com",
        SMTP_PORT: "465",
        SMTP_USER: "resend",
        SMTP_PASS: "super-secret-smtp-pass",
        SMTP_FROM: "Patchwire <auth@patchwire.dev>"
      });

      expect(cfg.apiPort).toBe(4000);
      expect(cfg.nodeEnv).toBe("production");
      expect(cfg.jwtPrivateKey).toContain("\n");
      expect(cfg.smtp.port).toBe(465);
    });

    it("throws on missing env vars without echoing secret values", () => {
      let caughtMessage = "";
      try {
        loadConfig({
          OTP_PEPPER: "short",
          SMTP_PASS: "do-not-leak-this-secret"
        });
      } catch (err) {
        caughtMessage = err instanceof Error ? err.message : String(err);
      }
      expect(caughtMessage).toMatch(/Invalid API configuration/);
      expect(caughtMessage).not.toContain("do-not-leak-this-secret");
    });
  });

  describe("db/tx and db/pool", () => {
    it("creates a pg pool", async () => {
      const pool = createDbPool("postgresql://noesis_app:test@127.0.0.1:54322/postgres");
      expect(typeof pool.connect).toBe("function");
      await pool.end();
    });

    it("wraps queries in BEGIN -> set_config -> COMMIT and releases client", async () => {
      const queries: Array<{ sql: string; values: unknown[] | undefined }> = [];
      let releasedWith: unknown = "not-called";

      const fakeClient: PoolClientLike = {
        async query<Row = Record<string, unknown>>(sql: string, values?: unknown[]) {
          queries.push({ sql, values });
          return { rows: [{ ok: true }] as unknown as Row[], rowCount: 1 };
        },
        release(err?: boolean | Error) {
          releasedWith = err;
        }
      };
      const fakePool: PoolLike = {
        async connect() {
          return fakeClient;
        }
      };

      const res = await withOrgTx(
        fakePool,
        { userId: "user-1", orgId: "org-1" },
        async (client) => {
          return client.query("SELECT 1");
        }
      );

      expect(res.rows).toEqual([{ ok: true }]);
      expect(queries).toEqual([
        { sql: "BEGIN", values: undefined },
        {
          sql: "SELECT set_config('app.user_id', $1, true), set_config('app.org_id', $2, true)",
          values: ["user-1", "org-1"]
        },
        { sql: "SELECT 1", values: undefined },
        { sql: "COMMIT", values: undefined }
      ]);
      expect(releasedWith).toBeUndefined();
    });

    it("rolls back and releases on query failure and defaults unauthenticated context to empty strings", async () => {
      const queries: string[] = [];
      let released = false;

      const fakeClient: PoolClientLike = {
        async query<Row = Record<string, unknown>>(sql: string) {
          queries.push(sql);
          if (sql === "SELECT boom()") {
            throw new Error("boom");
          }
          return { rows: [] as Row[], rowCount: 0 };
        },
        release() {
          released = true;
        }
      };
      const fakePool: PoolLike = {
        async connect() {
          return fakeClient;
        }
      };

      await expect(
        withOrgTxFromRequest(fakePool, {}, async (client) => client.query("SELECT boom()"))
      ).rejects.toThrow("boom");

      expect(queries).toEqual([
        "BEGIN",
        "SELECT set_config('app.user_id', $1, true), set_config('app.org_id', $2, true)",
        "SELECT boom()",
        "ROLLBACK"
      ]);
      expect(released).toBe(true);
    });
  });

  describe("otp, jwt, session, and mail", () => {
    it("normalizes emails, generates 6-digit codes, and verifies HMAC hashes in constant time", () => {
      expect(normalizeEmail("  Alice+Tag@Example.COM ")).toBe("alice+tag@example.com");
      const code = generateOtpCode();
      expect(code).toMatch(/^\d{6}$/);

      const pepper = "test-pepper-0123456789abcdef";
      const hash = hashOtpCode("Alice@Example.com", code, pepper);
      expect(verifyOtpHash("  alice@example.com ", code, hash, pepper)).toBe(true);
      expect(verifyOtpHash("alice@example.com", "000000", hash, pepper)).toBe(
        code === "000000"
      );
      expect(verifyOtpHash("bob@example.com", code, hash, pepper)).toBe(false);
      expect(verifyOtpHash("alice@example.com", code, "short", pepper)).toBe(false);
    });

    it("enforces 3/hr email and 20/hr IP rate limits in InMemoryOtpRateLimiter", async () => {
      let nowMs = 1_700_000_000_000;
      const limiter = new InMemoryOtpRateLimiter({ now: () => nowMs });

      expect(await limiter.checkAndConsume("user@example.com", "1.2.3.4")).toEqual({
        allowed: true
      });
      expect(await limiter.checkAndConsume("USER@example.com", "1.2.3.4")).toEqual({
        allowed: true
      });
      expect(await limiter.checkAndConsume("user@example.com", "1.2.3.4")).toEqual({
        allowed: true
      });

      const fourth = await limiter.checkAndConsume("user@example.com", "1.2.3.4");
      expect(fourth.allowed).toBe(false);
      expect(fourth.reason).toBe("email_limit");

      nowMs += 3_600_001;
      expect((await limiter.checkAndConsume("user@example.com", "1.2.3.4")).allowed).toBe(true);

      for (let i = 0; i < 19; i += 1) {
        expect((await limiter.checkAndConsume(`u${i}@example.com`, "1.2.3.4")).allowed).toBe(
          true
        );
      }
      const twentyFirst = await limiter.checkAndConsume("u20@example.com", "1.2.3.4");
      expect(twentyFirst.allowed).toBe(false);
      expect(twentyFirst.reason).toBe("ip_limit");
    });

    it("signs and verifies EdDSA JWTs and rejects non-EdDSA algorithms", async () => {
      const keys = generateEd25519Keypair();
      const { token, expiresAt } = await signAccessToken(
        {
          sub: "user-123",
          org: "org-456",
          role: "admin",
          sid: "sid-789"
        },
        keys.privateKeyPem
      );

      expect(new Date(expiresAt).getTime()).toBeGreaterThan(Date.now());
      const verified = await verifyAccessToken(token, keys.publicKeyPem);
      expect(verified.sub).toBe("user-123");
      expect(verified.org).toBe("org-456");
      expect(verified.role).toBe("admin");
      expect(verified.sid).toBe("sid-789");
      expect((verified.exp ?? 0) - (verified.iat ?? 0)).toBe(900);

      const hsToken = await new SignJWT({ org: "org-456", role: "owner", sid: "sid-789" })
        .setProtectedHeader({ alg: "HS256" })
        .setSubject("user-123")
        .setIssuedAt()
        .setExpirationTime("15m")
        .sign(new TextEncoder().encode("secret-hmac-key-not-eddsa-123456"));

      await expect(verifyAccessToken(hsToken, keys.publicKeyPem)).rejects.toThrow();

      const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
      const payload = Buffer.from(
        JSON.stringify({ sub: "user-123", org: "org-456", role: "owner", sid: "sid-789" })
      ).toString("base64url");
      await expect(
        verifyAccessToken(`${header}.${payload}.`, keys.publicKeyPem)
      ).rejects.toThrow();
    });

    it("hashes refresh tokens, validates CSRF tokens in constant time, and parses cookies safely", () => {
      const refresh = generateRefreshToken();
      expect(refresh.length).toBeGreaterThanOrEqual(40);
      expect(hashRefreshToken(refresh)).toMatch(/^[0-9a-f]{64}$/);

      const csrf = generateCsrfToken();
      expect(verifyCsrfTokens(csrf, csrf)).toBe(true);
      expect(verifyCsrfTokens(csrf, "different")).toBe(false);
      expect(verifyCsrfTokens("", "")).toBe(false);

      expect(parseCookies("pw_access=abc; pw_csrf=%ZZ; badpair")).toEqual({
        pw_access: "abc",
        pw_csrf: "%ZZ"
      });
    });

    it("renders OTP login email template and constructs nodemailer sender", () => {
      const rendered = renderOtpLoginEmail({ code: "123456" });
      expect(rendered.subject).toContain("Patchwire");
      expect(rendered.text).toContain("123456");
      expect(rendered.text).toContain("10 minutes");
      expect(rendered.html).toContain("123456");
      expect(rendered.html).toContain("10 minutes");

      const cfg = createTestConfig();
      const sender = createNodemailerSender(cfg.smtp);
      expect(typeof sender.sendMail).toBe("function");
    });
  });

  describe("PgAuthStore", () => {
    it("executes all Postgres auth functions inside withOrgTx", async () => {
      const calls: Array<{ sql: string; values: unknown[] | undefined }> = [];
      const fixedNow = new Date("2026-12-07T06:00:00.000Z");

      const fakePool: PoolLike = {
        async connect() {
          return {
            async query<Row = Record<string, unknown>>(sql: string, values?: unknown[]) {
              calls.push({ sql, values });
              if (sql.includes("noesis_patchwire_auth_count_recent_otps")) {
                return { rows: [{ email_count: "2", ip_count: "4" }] as unknown as Row[] };
              }
              if (sql.includes("noesis_patchwire_auth_create_otp")) {
                return { rows: [{ otp_id: "otp-uuid" }] as unknown as Row[] };
              }
              if (sql.includes("noesis_patchwire_auth_get_latest_otp")) {
                return {
                  rows: [
                    {
                      id: "otp-uuid",
                      code_hash: "hash",
                      attempts: 1,
                      expires_at: new Date("2026-12-07T06:10:00Z"),
                      consumed_at: null
                    }
                  ] as unknown as Row[]
                };
              }
              if (sql.includes("noesis_patchwire_auth_increment_otp_attempts")) {
                return { rows: [{ attempts: 2 }] as unknown as Row[] };
              }
              if (sql.includes("noesis_patchwire_auth_consume_otp_and_login")) {
                return {
                  rows: [
                    {
                      user_id: "u1",
                      email: "user@example.com",
                      name: null,
                      user_status: "active",
                      org_id: "o1",
                      org_name: "Org 1",
                      org_slug: "org-1",
                      org_plan: "free",
                      role: "owner",
                      session_id: "s1",
                      family_id: "f1"
                    }
                  ] as unknown as Row[]
                };
              }
              if (sql.includes("noesis_patchwire_auth_rotate_session")) {
                return {
                  rows: [
                    {
                      outcome: "ok",
                      session_id: "s2",
                      family_id: "f1",
                      user_id: "u1",
                      org_id: "o1",
                      role: "owner"
                    }
                  ] as unknown as Row[]
                };
              }
              if (sql.includes("noesis_patchwire_auth_check_session")) {
                return { rows: [{ active: true }] as unknown as Row[] };
              }
              return { rows: [] as Row[] };
            },
            release() {}
          };
        }
      };

      const pgStore = new PgAuthStore(fakePool, { now: () => fixedNow });
      const counts = await pgStore.countRecentOtps("User@Example.com", "127.0.0.1", 3600);
      expect(counts).toEqual({ emailCount: 2, ipCount: 4 });
      const countCall = calls.find((c) =>
        c.sql.includes("noesis_patchwire_auth_count_recent_otps($1, $2, $3)")
      );
      expect(countCall?.values).toEqual([
        "user@example.com",
        "127.0.0.1",
        "2026-12-07T05:00:00.000Z"
      ]);

      const created = await pgStore.createOtp({
        email: "User@Example.com",
        codeHash: "hash",
        ip: "127.0.0.1",
        expiresAt: new Date("2026-12-07T06:10:00Z")
      });
      expect(created).toEqual({ otpId: "otp-uuid" });

      const latest = await pgStore.getLatestOtp("User@Example.com");
      expect(latest?.id).toBe("otp-uuid");
      expect(latest?.email).toBe("user@example.com");
      expect(latest?.createdAt).toEqual(fixedNow);

      expect(await pgStore.incrementOtpAttempts("otp-uuid")).toEqual({ attempts: 2 });

      const login = await pgStore.consumeOtpAndLogin({
        otpId: "otp-uuid",
        email: "User@Example.com",
        refreshHash: "rh",
        refreshExpiresAt: new Date("2027-01-06T00:00:00.000Z"),
        userAgent: "vitest",
        ip: "127.0.0.1"
      });
      expect(login?.sessionId).toBe("s1");
      expect(login?.org.role).toBe("owner");
      const loginCall = calls.find((c) =>
        c.sql.includes("noesis_patchwire_auth_consume_otp_and_login($1, $2, $3, $4, $5, $6)")
      );
      expect(loginCall?.values).toEqual([
        "otp-uuid",
        "user@example.com",
        "rh",
        "vitest",
        "127.0.0.1",
        "2027-01-06T00:00:00.000Z"
      ]);

      const rotated = await pgStore.rotateSession({
        refreshHash: "rh",
        newRefreshHash: "rh2",
        newExpiresAt: new Date("2027-01-06T00:00:00.000Z"),
        userAgent: "vitest",
        ip: "127.0.0.1"
      });
      expect(rotated.status).toBe("rotated");
      const rotateCall = calls.find((c) =>
        c.sql.includes("noesis_patchwire_auth_rotate_session($1, $2, $3, $4, $5)")
      );
      expect(rotateCall?.values).toEqual([
        "rh",
        "rh2",
        "vitest",
        "127.0.0.1",
        "2027-01-06T00:00:00.000Z"
      ]);

      expect(await pgStore.isSessionActive("s2", "u1", "o1")).toBe(true);
      await pgStore.revokeSessionFamily("s2", "u1", "o1");

      // RPC-logged auth actions and null-org events do not issue direct INSERTs
      await pgStore.recordAudit({
        orgId: "o1",
        actorUserId: "u1",
        action: "auth.otp.sent",
        targetType: "auth_otp",
        targetId: "otp-uuid",
        meta: { deliveryStatus: "sent" }
      });
      await pgStore.recordAudit({
        orgId: null,
        actorUserId: null,
        action: "repo.updated",
        targetType: "repo",
        targetId: "r1",
        meta: {}
      });
      expect(calls.some((c) => c.sql.includes("INSERT INTO noesis_patchwire_audit_log"))).toBe(
        false
      );

      // Non-RPC org-scoped audit events execute direct INSERT inside withOrgTx
      await pgStore.recordAudit({
        orgId: "o1",
        actorUserId: "u1",
        action: "repo.updated",
        targetType: "repo",
        targetId: "r1",
        meta: { enabled: true }
      });

      const executedSql = calls.map((c) => c.sql);
      expect(
        executedSql.some((s) =>
          s.includes("SELECT noesis_patchwire_auth_create_otp($1, $2, $3, $4) AS otp_id")
        )
      ).toBe(true);
      expect(
        executedSql.some((s) => s.includes("noesis_patchwire_auth_get_latest_otp($1)"))
      ).toBe(true);
      expect(
        executedSql.some((s) =>
          s.includes("SELECT noesis_patchwire_auth_increment_otp_attempts($1) AS attempts")
        )
      ).toBe(true);
      expect(
        executedSql.some((s) => s.includes("noesis_patchwire_auth_revoke_family($1, $2, $3)"))
      ).toBe(true);
      expect(
        executedSql.some((s) =>
          s.includes("SELECT noesis_patchwire_auth_check_session($1, $2, $3) AS active")
        )
      ).toBe(true);
      expect(executedSql.some((s) => s.includes("INSERT INTO noesis_patchwire_audit_log"))).toBe(
        true
      );
    });
  });

  describe("Auth HTTP flow and middleware", () => {
    it("supports OTP request/verify, single-use OTP, attempt limit, refresh rotation, reuse revocation, and logout", async () => {
      const keys = generateEd25519Keypair();
      const config = createTestConfig(keys);
      const authStore = new InMemoryAuthStore();
      const { mailer, sent, setShouldFail } = createFakeMailer();
      const app = createApp({ config, authStore, mailer });

      await withServer(app, async (baseUrl) => {
        const healthRes = await fetch(`${baseUrl}/health`);
        expect(healthRes.status).toBe(200);
        expect(await healthRes.json()).toEqual({ app: "patchwire", service: "api", ok: true });

        const invalidReq = await fetch(`${baseUrl}/auth/otp/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "not-an-email" })
        });
        expect(invalidReq.status).toBe(400);

        const req1 = await fetch(`${baseUrl}/auth/otp/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "NewUser@Example.COM" })
        });
        expect(req1.status).toBe(200);
        const body1 = await req1.json();
        expect(body1).toEqual({
          ok: true,
          message: "If that email can sign in, a login code has been sent.",
          expiresInSeconds: 600
        });
        expect(sent).toHaveLength(1);
        const firstCode = extractOtpCodeFromMail(sent[0]);

        setShouldFail(true);
        const reqFailMail = await fetch(`${baseUrl}/auth/otp/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "other@example.com" })
        });
        expect(reqFailMail.status).toBe(200);
        expect(await reqFailMail.json()).toEqual(body1);
        setShouldFail(false);

        for (let attempt = 0; attempt < 5; attempt += 1) {
          const wrongRes = await fetch(`${baseUrl}/auth/otp/verify`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              email: "newuser@example.com",
              code: firstCode === "999999" ? "888888" : "999999"
            })
          });
          expect(wrongRes.status).toBe(401);
        }
        const sixthAttempt = await fetch(`${baseUrl}/auth/otp/verify`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "newuser@example.com", code: firstCode })
        });
        expect(sixthAttempt.status).toBe(401);

        const req2 = await fetch(`${baseUrl}/auth/otp/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "newuser@example.com" })
        });
        expect(req2.status).toBe(200);
        const secondCode = extractOtpCodeFromMail(sent[1]);

        const verifyRes = await fetch(`${baseUrl}/auth/otp/verify`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "newuser@example.com", code: secondCode })
        });
        expect(verifyRes.status).toBe(200);
        const verifyJson = (await verifyRes.json()) as {
          user: { id: string; email: string };
          org: { id: string; role: string };
          csrfToken: string;
        };
        expect(verifyJson.user.email).toBe("newuser@example.com");
        expect(verifyJson.org.role).toBe("owner");

        const setCookies = parseSetCookieHeaders(verifyRes.headers.getSetCookie());
        const pwAccess = requireCookie(setCookies, "pw_access");
        const pwRefresh = requireCookie(setCookies, "pw_refresh");
        const pwCsrf = requireCookie(setCookies, "pw_csrf");
        expect(pwAccess.raw).toContain("HttpOnly");
        expect(pwAccess.raw).toContain("Secure");
        expect(pwAccess.raw).toContain("SameSite=Lax");
        expect(pwRefresh.raw).toContain("HttpOnly");
        expect(pwCsrf.raw).not.toContain("HttpOnly");

        const replayOtp = await fetch(`${baseUrl}/auth/otp/verify`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "newuser@example.com", code: secondCode })
        });
        expect(replayOtp.status).toBe(401);

        const initialRefreshCookie = pwRefresh.value;
        const initialCsrfCookie = pwCsrf.value;
        const noCsrfRefresh = await fetch(`${baseUrl}/auth/refresh`, {
          method: "POST",
          headers: {
            cookie: `pw_refresh=${initialRefreshCookie}; pw_csrf=${initialCsrfCookie}`
          }
        });
        expect(noCsrfRefresh.status).toBe(403);

        const refreshRes = await fetch(`${baseUrl}/auth/refresh`, {
          method: "POST",
          headers: {
            cookie: `pw_refresh=${initialRefreshCookie}; pw_csrf=${initialCsrfCookie}`,
            "x-csrf-token": initialCsrfCookie
          }
        });
        expect(refreshRes.status).toBe(200);
        const rotatedCookies = parseSetCookieHeaders(refreshRes.headers.getSetCookie());
        const rotatedRefresh = requireCookie(rotatedCookies, "pw_refresh").value;
        const rotatedAccess = requireCookie(rotatedCookies, "pw_access").value;
        const rotatedCsrf = requireCookie(rotatedCookies, "pw_csrf").value;
        expect(rotatedRefresh).not.toBe(initialRefreshCookie);

        const reuseRes = await fetch(`${baseUrl}/auth/refresh`, {
          method: "POST",
          headers: {
            cookie: `pw_refresh=${initialRefreshCookie}; pw_csrf=${rotatedCsrf}`,
            "x-csrf-token": rotatedCsrf
          }
        });
        expect(reuseRes.status).toBe(401);

        const afterReuseRefresh = await fetch(`${baseUrl}/auth/refresh`, {
          method: "POST",
          headers: {
            cookie: `pw_refresh=${rotatedRefresh}; pw_csrf=${rotatedCsrf}`,
            "x-csrf-token": rotatedCsrf
          }
        });
        expect(afterReuseRefresh.status).toBe(401);

        const afterReuseLogout = await fetch(`${baseUrl}/auth/logout`, {
          method: "POST",
          headers: {
            cookie: `pw_access=${rotatedAccess}; pw_csrf=${rotatedCsrf}`,
            "x-csrf-token": rotatedCsrf
          }
        });
        expect(afterReuseLogout.status).toBe(401);

        const req3 = await fetch(`${baseUrl}/auth/otp/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "newuser@example.com" })
        });
        expect(req3.status).toBe(200);
        const thirdCode = extractOtpCodeFromMail(sent[2]);

        const req4 = await fetch(`${baseUrl}/auth/otp/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "newuser@example.com" })
        });
        expect(req4.status).toBe(429);
        expect(req4.headers.get("retry-after")).toBeTruthy();

        const verify3 = await fetch(`${baseUrl}/auth/otp/verify`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "newuser@example.com", code: thirdCode })
        });
        expect(verify3.status).toBe(200);
        const cookies3 = parseSetCookieHeaders(verify3.headers.getSetCookie());
        const access3 = requireCookie(cookies3, "pw_access").value;
        const refresh3 = requireCookie(cookies3, "pw_refresh").value;
        const csrf3 = requireCookie(cookies3, "pw_csrf").value;

        const logoutRes = await fetch(`${baseUrl}/auth/logout`, {
          method: "POST",
          headers: {
            cookie: `pw_access=${access3}; pw_csrf=${csrf3}`,
            "x-csrf-token": csrf3
          }
        });
        expect(logoutRes.status).toBe(200);
        expect(await logoutRes.json()).toEqual({ ok: true });

        const postLogoutRefresh = await fetch(`${baseUrl}/auth/refresh`, {
          method: "POST",
          headers: {
            cookie: `pw_refresh=${refresh3}; pw_csrf=${csrf3}`,
            "x-csrf-token": csrf3
          }
        });
        expect(postLogoutRefresh.status).toBe(401);

        const actions = authStore.getAuditEvents().map((a) => a.action);
        expect(actions).toContain("auth.otp.sent");
        expect(actions).toContain("auth.otp.failed");
        expect(actions).toContain("auth.otp.verified");
        expect(actions).toContain("auth.session.refreshed");
        expect(actions).toContain("auth.session.reuse_detected");
        expect(actions).toContain("auth.session.logged_out");
      });
    });

    it("enforces requireRole hierarchy (viewer < member < admin < owner) and active session check", async () => {
      const keys = generateEd25519Keypair();
      const config = createTestConfig(keys);
      const authStore = new InMemoryAuthStore();
      const { mailer } = createFakeMailer();
      const app = createApp({ config, authStore, mailer });

      const seeded = authStore.seedUser({
        email: "viewer@example.com",
        role: "viewer"
      });
      const code = "654321";
      const { otpId } = await authStore.createOtp({
        email: seeded.user.email,
        codeHash: hashOtpCode(seeded.user.email, code, config.otpPepper),
        ip: "127.0.0.1",
        expiresAt: new Date(Date.now() + 600_000)
      });
      const login = await authStore.consumeOtpAndLogin({
        otpId,
        email: seeded.user.email,
        refreshHash: hashRefreshToken(generateRefreshToken()),
        refreshExpiresAt: new Date(Date.now() + 86_400_000),
        userAgent: "vitest",
        ip: "127.0.0.1"
      });
      if (!login) {
        throw new Error("Expected login result");
      }
      const { token } = await signAccessToken(
        {
          sub: seeded.user.id,
          org: seeded.org.id,
          role: "viewer",
          sid: login.sessionId
        },
        keys.privateKeyPem
      );

      const mw = createAuthMiddleware({
        publicKeyPem: keys.publicKeyPem,
        authStore
      });
      app.get("/test/viewer", mw.requireAuth, mw.requireRole("viewer"), (_req, res) => {
        res.json({ ok: true });
      });
      app.get("/test/admin", mw.requireAuth, mw.requireRole("admin"), (_req, res) => {
        res.json({ ok: true });
      });

      await withServer(app, async (baseUrl) => {
        const viewerOk = await fetch(`${baseUrl}/test/viewer`, {
          headers: { authorization: `Bearer ${token}` }
        });
        expect(viewerOk.status).toBe(200);

        const adminForbidden = await fetch(`${baseUrl}/test/admin`, {
          headers: { authorization: `Bearer ${token}` }
        });
        expect(adminForbidden.status).toBe(403);

        const missingAuth = await fetch(`${baseUrl}/test/viewer`);
        expect(missingAuth.status).toBe(401);
      });
    });

    it("rejects expired OTPs during verification and enforces 20/hr IP limit", async () => {
      let currentNow = new Date();
      const keys = generateEd25519Keypair();
      const config = createTestConfig(keys);
      const authStore = new InMemoryAuthStore({ now: () => currentNow });
      const { mailer, sent } = createFakeMailer();
      const app = createApp({ config, authStore, mailer, now: () => currentNow });

      await withServer(app, async (baseUrl) => {
        const reqRes = await fetch(`${baseUrl}/auth/otp/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "expiry@example.com" })
        });
        expect(reqRes.status).toBe(200);
        const code = extractOtpCodeFromMail(sent[0]);

        currentNow = new Date(currentNow.getTime() + 10 * 60 * 1000 + 1000);

        const verifyRes = await fetch(`${baseUrl}/auth/otp/verify`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "expiry@example.com", code })
        });
        expect(verifyRes.status).toBe(401);

        // Exhaust remaining 19 of 20/hr IP limit from 127.0.0.1 using distinct emails
        for (let i = 0; i < 19; i += 1) {
          const r = await fetch(`${baseUrl}/auth/otp/request`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ email: `ip-user-${i}@example.com` })
          });
          expect(r.status).toBe(200);
        }
        const blockedByIp = await fetch(`${baseUrl}/auth/otp/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "ip-user-19@example.com" })
        });
        expect(blockedByIp.status).toBe(429);
      });
    });
  });
});
