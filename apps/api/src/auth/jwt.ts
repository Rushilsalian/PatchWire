import { SignJWT, importPKCS8, importSPKI, jwtVerify, type CryptoKey } from "jose";
import { z } from "zod";
import type { SessionClaims } from "@patchwire/shared";

export const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;

const sessionClaimsSchema = z.object({
  sub: z.string().min(1),
  org: z.string().min(1),
  role: z.enum(["owner", "admin", "member", "viewer"]),
  sid: z.string().min(1),
  iat: z.number().int().optional(),
  exp: z.number().int().optional()
});

export interface SignAccessTokenOptions {
  readonly now?: Date | undefined;
}

/**
 * Signs a 15-minute EdDSA (Ed25519) access JWT carrying `sub`, `org`, `role`, and `sid`.
 */
export async function signAccessToken(
  claims: Omit<SessionClaims, "iat" | "exp">,
  privateKey: string | CryptoKey,
  options: SignAccessTokenOptions = {}
): Promise<{ token: string; expiresAt: string }> {
  const signingKey =
    typeof privateKey === "string" ? await importPKCS8(privateKey, "EdDSA") : privateKey;
  const nowDate = options.now ?? new Date();
  const nowSec = Math.floor(nowDate.getTime() / 1000);
  const expSec = nowSec + ACCESS_TOKEN_TTL_SECONDS;

  const token = await new SignJWT({
    org: claims.org,
    role: claims.role,
    sid: claims.sid
  })
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT" })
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
 * Explicitly restricts verification to `algorithms: ["EdDSA"]` to block algorithm confusion.
 */
export async function verifyAccessToken(
  token: string,
  publicKey: string | CryptoKey
): Promise<SessionClaims> {
  const verifyingKey =
    typeof publicKey === "string" ? await importSPKI(publicKey, "EdDSA") : publicKey;
  const { payload } = await jwtVerify(token, verifyingKey, {
    algorithms: ["EdDSA"]
  });

  const parsed = sessionClaimsSchema.parse(payload);
  return {
    sub: parsed.sub,
    org: parsed.org,
    role: parsed.role,
    sid: parsed.sid,
    ...(parsed.iat !== undefined ? { iat: parsed.iat } : {}),
    ...(parsed.exp !== undefined ? { exp: parsed.exp } : {})
  };
}
