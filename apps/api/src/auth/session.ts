import crypto from "node:crypto";
import type { CookieOptions, Response } from "express";
import { ACCESS_TOKEN_TTL_SECONDS } from "./jwt.js";

export const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;

export const ACCESS_COOKIE_NAME = "pw_access";
export const REFRESH_COOKIE_NAME = "pw_refresh";
export const CSRF_COOKIE_NAME = "pw_csrf";
export const CSRF_HEADER_NAME = "x-csrf-token";
export const REFRESH_COOKIE_PATH = "/auth";

const BASE_COOKIE_OPTIONS: CookieOptions = {
  secure: true,
  sameSite: "lax",
  path: "/"
};

/**
 * Generates an opaque 256-bit URL-safe refresh token.
 */
export function generateRefreshToken(): string {
  return crypto.randomBytes(32).toString("base64url");
}

/**
 * Computes the SHA-256 hex digest of a refresh token for database storage.
 */
export function hashRefreshToken(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

/**
 * Generates an opaque 256-bit URL-safe CSRF token for double-submit validation.
 */
export function generateCsrfToken(): string {
  return crypto.randomBytes(32).toString("base64url");
}

/**
 * Constant-time comparison for CSRF cookie and header tokens.
 */
export function verifyCsrfTokens(cookieToken: string, headerToken: string): boolean {
  if (cookieToken.length === 0 || headerToken.length === 0) {
    return false;
  }

  const cookieBuf = Buffer.from(cookieToken, "utf8");
  const headerBuf = Buffer.from(headerToken, "utf8");

  if (cookieBuf.length !== headerBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(cookieBuf, headerBuf);
}

export interface AuthCookieTokens {
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly csrfToken: string;
}

/**
 * Sets `pw_access`, `pw_refresh` (scoped to `/auth`), and `pw_csrf` cookies with PRD security flags.
 */
export function setAuthCookies(res: Response, tokens: AuthCookieTokens): void {
  res.cookie(ACCESS_COOKIE_NAME, tokens.accessToken, {
    ...BASE_COOKIE_OPTIONS,
    httpOnly: true,
    maxAge: ACCESS_TOKEN_TTL_SECONDS * 1000
  });

  res.cookie(REFRESH_COOKIE_NAME, tokens.refreshToken, {
    ...BASE_COOKIE_OPTIONS,
    path: REFRESH_COOKIE_PATH,
    httpOnly: true,
    maxAge: REFRESH_TOKEN_TTL_SECONDS * 1000
  });

  res.cookie(CSRF_COOKIE_NAME, tokens.csrfToken, {
    ...BASE_COOKIE_OPTIONS,
    httpOnly: false,
    maxAge: REFRESH_TOKEN_TTL_SECONDS * 1000
  });
}

/**
 * Clears all authentication and CSRF cookies.
 */
export function clearAuthCookies(res: Response): void {
  res.clearCookie(ACCESS_COOKIE_NAME, {
    ...BASE_COOKIE_OPTIONS,
    httpOnly: true
  });
  res.clearCookie(REFRESH_COOKIE_NAME, {
    ...BASE_COOKIE_OPTIONS,
    path: REFRESH_COOKIE_PATH,
    httpOnly: true
  });
  res.clearCookie(CSRF_COOKIE_NAME, {
    ...BASE_COOKIE_OPTIONS,
    httpOnly: false
  });
}

/**
 * Parses an HTTP `Cookie` header into a key-value map without throwing on malformed encoding.
 */
export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  if (!cookieHeader) {
    return {};
  }

  const result: Record<string, string> = {};
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const eqIndex = pair.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    const key = pair.slice(0, eqIndex).trim();
    const rawValue = pair.slice(eqIndex + 1).trim();
    if (!key) {
      continue;
    }
    try {
      result[key] = decodeURIComponent(rawValue);
    } catch {
      result[key] = rawValue;
    }
  }
  return result;
}
