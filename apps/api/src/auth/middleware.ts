import type { NextFunction, Request, RequestHandler, Response } from "express";
import type { CryptoKey } from "jose";
import { hasMinimumRole, type OrgRole, type OrgTxContext, type SessionClaims } from "@patchwire/shared";
import { verifyAccessToken } from "./jwt.js";
import {
  ACCESS_COOKIE_NAME,
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  parseCookies,
  verifyCsrfTokens
} from "./session.js";
import type { AuthStore } from "./store.js";

export interface AuthContext {
  readonly claims: SessionClaims;
  readonly context: OrgTxContext;
}

export interface AuthenticatedRequest extends Request {
  auth?: AuthContext | undefined;
}

export interface AuthMiddlewareDeps {
  readonly publicKeyPem: string | CryptoKey;
  readonly authStore: Pick<AuthStore, "isSessionActive"> &
    Partial<Pick<AuthStore, "getActiveSessionRole">>;
  readonly now?: (() => Date) | undefined;
}

export interface AuthMiddleware {
  readonly requireAuth: RequestHandler;
  readonly requireCsrf: RequestHandler;
  requireRole(minRole: OrgRole): RequestHandler;
}

const SAFE_HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export function extractAccessToken(req: Request): string | null {
  const authHeader = req.get("authorization");
  if (authHeader) {
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (match?.[1]) {
      return match[1].trim();
    }
  }

  const cookies = parseCookies(req.headers.cookie);
  const cookieToken = cookies[ACCESS_COOKIE_NAME];
  return cookieToken && cookieToken.length > 0 ? cookieToken : null;
}

/**
 * Builds Express middleware for EdDSA JWT + live active-session/role authentication,
 * double-submit CSRF validation, and org-role authorization.
 */
export function createAuthMiddleware(deps: AuthMiddlewareDeps): AuthMiddleware {
  const requireAuth: RequestHandler = async (
    req: Request,
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    const token = extractAccessToken(req);
    if (!token) {
      res.status(401).json({ error: "Authentication required" });
      return;
    }

    let claims: SessionClaims;
    try {
      claims = await verifyAccessToken(
        token,
        deps.publicKeyPem,
        deps.now ? { currentDate: deps.now() } : {}
      );
    } catch {
      res.status(401).json({ error: "Invalid or expired access token" });
      return;
    }

    let liveRole: OrgRole | undefined;
    try {
      if (deps.authStore.getActiveSessionRole) {
        const sessionState = await deps.authStore.getActiveSessionRole(
          claims.sid,
          claims.sub,
          claims.org
        );
        if (!sessionState.active) {
          res.status(401).json({ error: "Session is expired or revoked" });
          return;
        }
        liveRole = sessionState.role;
      } else {
        const active = await deps.authStore.isSessionActive(claims.sid, claims.sub, claims.org);
        if (!active) {
          res.status(401).json({ error: "Session is expired or revoked" });
          return;
        }
      }
    } catch (err) {
      next(err);
      return;
    }

    const effectiveClaims: SessionClaims = liveRole ? { ...claims, role: liveRole } : claims;

    (req as AuthenticatedRequest).auth = {
      claims: effectiveClaims,
      context: {
        userId: effectiveClaims.sub,
        orgId: effectiveClaims.org
      }
    };
    next();
  };

  const requireCsrf: RequestHandler = (
    req: Request,
    res: Response,
    next: NextFunction
  ): void => {
    if (SAFE_HTTP_METHODS.has(req.method.toUpperCase())) {
      next();
      return;
    }

    const cookies = parseCookies(req.headers.cookie);
    const cookieToken = cookies[CSRF_COOKIE_NAME] ?? "";
    const headerToken = req.get(CSRF_HEADER_NAME) ?? "";

    if (!verifyCsrfTokens(cookieToken, headerToken)) {
      res.status(403).json({ error: "Invalid CSRF token" });
      return;
    }

    next();
  };

  function requireRole(minRole: OrgRole): RequestHandler {
    return (req: Request, res: Response, next: NextFunction): void => {
      const auth = (req as AuthenticatedRequest).auth;
      if (!auth) {
        res.status(401).json({ error: "Authentication required" });
        return;
      }

      if (!hasMinimumRole(auth.claims.role, minRole)) {
        res.status(403).json({ error: "Insufficient permissions" });
        return;
      }

      next();
    };
  }

  return {
    requireAuth,
    requireCsrf,
    requireRole
  };
}
