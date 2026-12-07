import { createHmac, createPublicKey, randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import { exportSPKI, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ORG_ROLE_RANK, type OrgRole, type SessionClaims } from "@patchwire/shared";
import { verifyAccessToken } from "../../apps/api/src/auth/jwt.js";
import { createAuthMiddleware } from "../../apps/api/src/auth/middleware.js";

function toBase64Url(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64url");
}

function forgeAlgNoneJwt(claims: SessionClaims): string {
  const header = toBase64Url(JSON.stringify({ alg: "none", typ: "JWT" }));
  const payload = toBase64Url(JSON.stringify(claims));
  return `${header}.${payload}.`;
}

function forgeHs256WithPublicKey(claims: SessionClaims, secretBytes: Buffer | string): string {
  const header = toBase64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = toBase64Url(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const sig = createHmac("sha256", secretBytes).update(signingInput).digest();
  return `${signingInput}.${toBase64Url(sig)}`;
}

describe("Phase 1 RBAC, CSRF, and JWT Algorithm-Confusion Guards", () => {
  let server: Server;
  let baseUrl = "";
  let privateKey: Awaited<ReturnType<typeof generateKeyPair>>["privateKey"];
  let publicKeyPem = "";
  let publicKeyDer: Buffer = Buffer.alloc(0);
  const revokedSids = new Set<string>();

  async function mintAccessJwt(
    role: OrgRole,
    overrides: Partial<{
      sid: string;
      sub: string;
      org: string;
      iss: string | null;
      aud: string | null;
      expOffsetSec: number;
    }> = {}
  ): Promise<string> {
    const nowSec = Math.floor(Date.now() / 1000);
    const sid = overrides.sid ?? randomUUID();
    const exp = nowSec + (overrides.expOffsetSec ?? 900);
    const builder = new SignJWT({
      org: overrides.org ?? randomUUID(),
      role,
      sid
    })
      .setProtectedHeader({ alg: "EdDSA", typ: "JWT" })
      .setSubject(overrides.sub ?? randomUUID())
      .setIssuedAt(nowSec)
      .setExpirationTime(exp);

    if (overrides.iss !== null) {
      builder.setIssuer(overrides.iss ?? "patchwire");
    }
    if (overrides.aud !== null) {
      builder.setAudience(overrides.aud ?? "patchwire-api");
    }

    return builder.sign(privateKey);
  }

  beforeAll(async () => {
    const pair = await generateKeyPair("EdDSA", { crv: "Ed25519" });
    privateKey = pair.privateKey;
    publicKeyPem = await exportSPKI(pair.publicKey);
    publicKeyDer = createPublicKey(publicKeyPem).export({ format: "der", type: "spki" });

    const auth = createAuthMiddleware({
      publicKeyPem,
      authStore: {
        isSessionActive: async (sid: string) => !revokedSids.has(sid)
      }
    });

    const app = express();
    app.use(express.json());
    app.use(auth.requireAuth);
    app.use(auth.requireCsrf);

    const roles: readonly OrgRole[] = ["viewer", "member", "admin", "owner"];
    for (const role of roles) {
      app.get(`/rbac/${role}`, auth.requireRole(role), (_req, res) => {
        res.status(200).json({ ok: true, required: role });
      });
    }

    app.get("/csrf/read", auth.requireRole("viewer"), (_req, res) => {
      res.status(200).json({ method: "GET" });
    });
    app.post("/csrf/write", auth.requireRole("member"), (_req, res) => {
      res.status(200).json({ method: "POST" });
    });
    app.patch("/csrf/write", auth.requireRole("member"), (_req, res) => {
      res.status(200).json({ method: "PATCH" });
    });
    app.delete("/csrf/write", auth.requireRole("member"), (_req, res) => {
      res.status(200).json({ method: "DELETE" });
    });

    server = createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  describe("CSRF protection", () => {
    it("allows GET without X-CSRF-Token and rejects POST/PATCH/DELETE with 403 when CSRF header is missing or mismatched", async () => {
      const token = await mintAccessJwt("owner");
      const csrfCookie = "csrf-token-value-12345";

      const getRes = await fetch(`${baseUrl}/csrf/read`, {
        method: "GET",
        headers: {
          cookie: `pw_access=${token}`
        }
      });
      expect(getRes.status).toBe(200);

      for (const method of ["POST", "PATCH", "DELETE"] as const) {
        const missingHeader = await fetch(`${baseUrl}/csrf/write`, {
          method,
          headers: {
            cookie: `pw_access=${token}; pw_csrf=${csrfCookie}`
          }
        });
        expect(missingHeader.status, `${method} without X-CSRF-Token`).toBe(403);

        const mismatchedHeader = await fetch(`${baseUrl}/csrf/write`, {
          method,
          headers: {
            cookie: `pw_access=${token}; pw_csrf=${csrfCookie}`,
            "x-csrf-token": "wrong-csrf-token"
          }
        });
        expect(mismatchedHeader.status, `${method} with mismatched X-CSRF-Token`).toBe(403);

        const missingCookie = await fetch(`${baseUrl}/csrf/write`, {
          method,
          headers: {
            cookie: `pw_access=${token}`,
            "x-csrf-token": csrfCookie
          }
        });
        expect(missingCookie.status, `${method} without pw_csrf cookie`).toBe(403);

        const validWrite = await fetch(`${baseUrl}/csrf/write`, {
          method,
          headers: {
            cookie: `pw_access=${token}; pw_csrf=${csrfCookie}`,
            "x-csrf-token": csrfCookie
          }
        });
        expect(validWrite.status, `${method} with matching CSRF cookie & header`).toBe(200);
      }
    });
  });

  describe("Role-based access control matrix", () => {
    const roles: readonly OrgRole[] = ["viewer", "member", "admin", "owner"];

    for (const actualRole of roles) {
      for (const requiredRole of roles) {
        const expectedStatus = ORG_ROLE_RANK[actualRole] >= ORG_ROLE_RANK[requiredRole] ? 200 : 403;

        it(`actual role "${actualRole}" requesting requireRole("${requiredRole}") returns ${expectedStatus}`, async () => {
          const token = await mintAccessJwt(actualRole);
          const res = await fetch(`${baseUrl}/rbac/${requiredRole}`, {
            method: "GET",
            headers: {
              cookie: `pw_access=${token}`
            }
          });
          expect(res.status).toBe(expectedStatus);
        });
      }
    }

    it("returns 401 when unauthenticated or when session sid is revoked", async () => {
      const unauthRes = await fetch(`${baseUrl}/rbac/viewer`);
      expect(unauthRes.status).toBe(401);

      const revokedSid = randomUUID();
      revokedSids.add(revokedSid);
      const revokedToken = await mintAccessJwt("owner", { sid: revokedSid });
      const revokedRes = await fetch(`${baseUrl}/rbac/viewer`, {
        headers: {
          authorization: `Bearer ${revokedToken}`
        }
      });
      expect(revokedRes.status).toBe(401);
    });
  });

  describe("JWT verification & algorithm-confusion attacks", () => {
    it("accepts a valid EdDSA access token", async () => {
      const token = await mintAccessJwt("admin");
      const claims = await verifyAccessToken(token, publicKeyPem);
      expect(claims.role).toBe("admin");
      expect(claims.sub).toBeTruthy();
      expect(claims.org).toBeTruthy();
      expect(claims.sid).toBeTruthy();
    });

    it("rejects alg: none forged JWTs directly and at HTTP middleware", async () => {
      const nowSec = Math.floor(Date.now() / 1000);
      const forgedNone = forgeAlgNoneJwt({
        sub: randomUUID(),
        org: randomUUID(),
        role: "owner",
        sid: randomUUID(),
        iat: nowSec,
        exp: nowSec + 900
      });

      await expect(verifyAccessToken(forgedNone, publicKeyPem)).rejects.toThrow();

      const res = await fetch(`${baseUrl}/rbac/viewer`, {
        headers: {
          cookie: `pw_access=${forgedNone}`
        }
      });
      expect(res.status).toBe(401);
    });

    it("rejects HS256 JWTs signed with the EdDSA public key (PEM and DER algorithm-confusion attacks)", async () => {
      const nowSec = Math.floor(Date.now() / 1000);
      const claims: SessionClaims = {
        sub: randomUUID(),
        org: randomUUID(),
        role: "owner",
        sid: randomUUID(),
        iat: nowSec,
        exp: nowSec + 900
      };

      const forgedPem = forgeHs256WithPublicKey(claims, publicKeyPem);
      const forgedDer = forgeHs256WithPublicKey(claims, publicKeyDer);

      await expect(verifyAccessToken(forgedPem, publicKeyPem)).rejects.toThrow();
      await expect(verifyAccessToken(forgedDer, publicKeyPem)).rejects.toThrow();

      for (const forged of [forgedPem, forgedDer]) {
        const res = await fetch(`${baseUrl}/rbac/viewer`, {
          headers: {
            authorization: `Bearer ${forged}`
          }
        });
        expect(res.status).toBe(401);
      }
    });

    it("rejects expired EdDSA JWTs", async () => {
      const expiredToken = await mintAccessJwt("owner", { expOffsetSec: -60 });
      await expect(verifyAccessToken(expiredToken, publicKeyPem)).rejects.toThrow();

      const res = await fetch(`${baseUrl}/rbac/viewer`, {
        headers: {
          cookie: `pw_access=${expiredToken}`
        }
      });
      expect(res.status).toBe(401);
    });

    it("rejects JWTs with missing or wrong iss/aud claims (SEC-P1-09)", async () => {
      const badIssuerAudTokens = await Promise.all([
        mintAccessJwt("owner", { iss: null }),
        mintAccessJwt("owner", { aud: null }),
        mintAccessJwt("owner", { iss: "evil-issuer" }),
        mintAccessJwt("owner", { aud: "other-api" })
      ]);

      for (const badToken of badIssuerAudTokens) {
        await expect(verifyAccessToken(badToken, publicKeyPem)).rejects.toThrow();

        const res = await fetch(`${baseUrl}/rbac/viewer`, {
          headers: {
            authorization: `Bearer ${badToken}`
          }
        });
        expect(res.status).toBe(401);
      }
    });

    it("rejects JWTs with non-UUID sub, org, or sid claims (SEC-P1-09)", async () => {
      const nonUuidTokens = await Promise.all([
        mintAccessJwt("owner", { sub: "not-a-uuid" }),
        mintAccessJwt("owner", { org: "not-a-uuid" }),
        mintAccessJwt("owner", { sid: "not-a-uuid" })
      ]);

      for (const badToken of nonUuidTokens) {
        await expect(verifyAccessToken(badToken, publicKeyPem)).rejects.toThrow();

        const res = await fetch(`${baseUrl}/rbac/viewer`, {
          headers: {
            cookie: `pw_access=${badToken}`
          }
        });
        expect(res.status).toBe(401);
      }
    });
  });
});
