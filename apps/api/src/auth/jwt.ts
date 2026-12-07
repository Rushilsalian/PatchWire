import { SignJWT, importPKCS8, importSPKI, jwtVerify, type CryptoKey } from "jose";
import { z } from "zod";
import type { SessionClaims } from "@patchwire/shared";

export const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
export const JWT_ISSUER = "patchwire";
export const JWT_AUDIENCE = "patchwire-api";

const MAX_KEY_CACHE_SIZE = 16;
const privateKeyCache = new Map<string, CryptoKey>();
const publicKeyCache = new Map<string, CryptoKey>();

const sessionClaimsSchema = z.object({
  sub: z.string().uuid(),
  org: z.string().uuid(),
  role: z.enum(["owner", "admin", "member", "viewer"]),
  sid: z.string().uuid(),
  iat: z.number().int(),
  exp: z.number().int()
});

export interface SignAccessTokenOptions {
  readonly now?: Date | undefined;
}

export interface VerifyAccessTokenOptions {
  readonly currentDate?: Date | undefined;
}

async function getCachedPrivateKey(privateKey: string | CryptoKey): Promise<CryptoKey> {
  if (typeof privateKey !== "string") {
    return privateKey;
  }
  const cached = privateKeyCache.get(privateKey);
  if (cached) {
    return cached;
  }
  const imported = await importPKCS8(privateKey, "EdDSA");
  if (privateKeyCache.size >= MAX_KEY_CACHE_SIZE) {
    privateKeyCache.clear();
  }
  privateKeyCache.set(privateKey, imported);
  return imported;
}

async function getCachedPublicKey(publicKey: string | CryptoKey): Promise<CryptoKey> {
  if (typeof publicKey !== "string") {
    return publicKey;
  }
  const cached = publicKeyCache.get(publicKey);
  if (cached) {
    return cached;
  }
  const imported = await importSPKI(publicKey, "EdDSA");
  if (publicKeyCache.size >= MAX_KEY_CACHE_SIZE) {
    publicKeyCache.clear();
  }
  publicKeyCache.set(publicKey, imported);
  return imported;
}

/**
 * Signs a 15-minute EdDSA (Ed25519) access JWT carrying `sub`, `org`, `role`, and `sid`.
 */
export async function signAccessToken(
  claims: Omit<SessionClaims, "iat" | "exp">,
  privateKey: string | CryptoKey,
  options: SignAccessTokenOptions = {}
): Promise<{ token: string; expiresAt: string }> {
  const signingKey = await getCachedPrivateKey(privateKey);
  const nowDate = options.now ?? new Date();
  const nowSec = Math.floor(nowDate.getTime() / 1000);
  const expSec = nowSec + ACCESS_TOKEN_TTL_SECONDS;

  const token = await new SignJWT({
    org: claims.org,
    role: claims.role,
    sid: claims.sid
  })
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT" })
    .setIssuer(JWT_ISSUER)
    .setAudience(JWT_AUDIENCE)
    .setSubject(claims.sub)
    .setIssuedAt(nowSec)
    .setExpirationTime(expSec)
    .sign(signingKey);

  return {
    token,
    expiresAt: new Date(expSec * 1000).toISOString()
  };
}

/**
 * Verifies an EdDSA access JWT and validates required session claims.
 * Explicitly restricts verification to `algorithms: ["EdDSA"]`, `iss`, `aud`, and required claims.
 */
export async function verifyAccessToken(
  token: string,
  publicKey: string | CryptoKey,
  options: VerifyAccessTokenOptions = {}
): Promise<SessionClaims> {
  const verifyingKey = await getCachedPublicKey(publicKey);
  const { payload } = await jwtVerify(token, verifyingKey, {
    algorithms: ["EdDSA"],
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
    requiredClaims: ["exp", "iat", "sub"],
    ...(options.currentDate ? { currentDate: options.currentDate } : {})
  });

  const parsed = sessionClaimsSchema.parse(payload);
  return {
    sub: parsed.sub,
    org: parsed.org,
    role: parsed.role,
    sid: parsed.sid,
    iat: parsed.iat,
    exp: parsed.exp
  };
}
