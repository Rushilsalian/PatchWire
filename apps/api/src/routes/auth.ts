import { Router, type Request, type Response } from "express";
import { z } from "zod";
import type { AuthVerifyResult, OtpRequestResult } from "@patchwire/shared";
import type { ApiConfig } from "../config.js";
import type { Mailer } from "../mail/mailer.js";
import { renderOtpLoginEmail } from "../mail/templates/otp-login.js";
import { signAccessToken } from "../auth/jwt.js";
import { type AuthMiddleware, type AuthenticatedRequest } from "../auth/middleware.js";
import {
  OTP_MAX_ATTEMPTS,
  OTP_RATE_LIMIT_EMAIL_PER_HOUR,
  OTP_RATE_LIMIT_IP_PER_HOUR,
  OTP_RATE_WINDOW_SECONDS,
  OTP_TTL_SECONDS,
  type OtpRateLimiter,
  generateOtpCode,
  hashOtpCode,
  normalizeEmail,
  verifyOtpHash
} from "../auth/otp.js";
import {
  REFRESH_COOKIE_NAME,
  REFRESH_TOKEN_TTL_SECONDS,
  clearAuthCookies,
  generateCsrfToken,
  generateRefreshToken,
  hashRefreshToken,
  parseCookies,
  setAuthCookies
} from "../auth/session.js";
import type { AuthStore } from "../auth/store.js";

const DUMMY_OTP_HASH = "0".repeat(64);
const GENERIC_OTP_REQUEST_MESSAGE =
  "If that email can sign in, a login code has been sent.";

const otpRequestBodySchema = z.object({
  email: z.string().trim().min(1).max(320).email()
});

const otpVerifyBodySchema = z.object({
  email: z.string().trim().min(1).max(320).email(),
  code: z.string().trim().regex(/^\d{6}$/)
});

export interface AuthRouterDeps {
  readonly config: ApiConfig;
  readonly authStore: AuthStore;
  readonly mailer: Mailer;
  readonly authMiddleware: AuthMiddleware;
  readonly otpRateLimiter?: OtpRateLimiter | undefined;
  readonly now?: (() => Date) | undefined;
}

function extractClientIp(req: Request): string | null {
  const ip = req.ip ?? req.socket?.remoteAddress;
  if (!ip || ip.trim().length === 0) {
    return null;
  }
  return ip.trim();
}

function createStoreBackedOtpRateLimiter(authStore: AuthStore): OtpRateLimiter {
  return {
    async checkAndConsume(normalizedEmail: string, ip: string | null) {
      const counts = await authStore.countRecentOtps(
        normalizedEmail,
        ip,
        OTP_RATE_WINDOW_SECONDS
      );
      if (counts.emailCount >= OTP_RATE_LIMIT_EMAIL_PER_HOUR) {
        return {
          allowed: false,
          reason: "email_limit",
          retryAfterSeconds: OTP_RATE_WINDOW_SECONDS
        };
      }
      if (ip !== null && counts.ipCount >= OTP_RATE_LIMIT_IP_PER_HOUR) {
        return {
          allowed: false,
          reason: "ip_limit",
          retryAfterSeconds: OTP_RATE_WINDOW_SECONDS
        };
      }
      return { allowed: true };
    }
  };
}

/**
 * Creates the `/auth` Express router implementing passwordless email-OTP login,
 * EdDSA + rotating refresh token sessions, CSRF protection, and family revocation.
 */
export function createAuthRouter(deps: AuthRouterDeps): Router {
  const router = Router();
  const now = deps.now ?? (() => new Date());
  const rateLimiter =
    deps.otpRateLimiter ?? createStoreBackedOtpRateLimiter(deps.authStore);

  router.post("/otp/request", async (req: Request, res: Response): Promise<void> => {
    const parsed = otpRequestBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Valid email is required" });
      return;
    }

    const email = normalizeEmail(parsed.data.email);
    const clientIp = extractClientIp(req);

    const rateDecision = await rateLimiter.checkAndConsume(email, clientIp);
    if (!rateDecision.allowed) {
      if (rateDecision.retryAfterSeconds !== undefined) {
        res.setHeader("Retry-After", String(rateDecision.retryAfterSeconds));
      }
      res.status(429).json({ error: "Too many login code requests. Try again later." });
      return;
    }

    const code = generateOtpCode();
    const codeHash = hashOtpCode(email, code, deps.config.otpPepper);
    const expiresAt = new Date(now().getTime() + OTP_TTL_SECONDS * 1000);

    const { otpId } = await deps.authStore.createOtp({
      email,
      codeHash,
      ip: clientIp,
      expiresAt
    });

    const emailContent = renderOtpLoginEmail({ code, expiresInMinutes: 10 });
    let deliveryStatus: "sent" | "failed" = "sent";
    try {
      await deps.mailer.sendMail({
        to: email,
        subject: emailContent.subject,
        text: emailContent.text,
        html: emailContent.html
      });
    } catch {
      deliveryStatus = "failed";
    }

    await deps.authStore.recordAudit({
      orgId: null,
      actorUserId: null,
      action: "auth.otp.sent",
      targetType: "auth_otp",
      targetId: otpId,
      meta: { deliveryStatus }
    });

    const responseBody: OtpRequestResult = {
      ok: true,
      message: GENERIC_OTP_REQUEST_MESSAGE,
      expiresInSeconds: OTP_TTL_SECONDS
    };
    res.status(200).json(responseBody);
  });

  router.post("/otp/verify", async (req: Request, res: Response): Promise<void> => {
    const parsed = otpVerifyBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Valid email and 6-digit code are required" });
      return;
    }

    const email = normalizeEmail(parsed.data.email);
    const code = parsed.data.code;
    const otp = await deps.authStore.getLatestOtp(email);

    if (
      !otp ||
      otp.consumedAt !== null ||
      otp.expiresAt.getTime() <= now().getTime() ||
      otp.attempts >= OTP_MAX_ATTEMPTS
    ) {
      verifyOtpHash(email, code, DUMMY_OTP_HASH, deps.config.otpPepper);
      await deps.authStore.recordAudit({
        orgId: null,
        actorUserId: null,
        action: "auth.otp.failed",
        targetType: "auth_otp",
        targetId: otp?.id ?? null,
        meta: {
          reason:
            otp && otp.attempts >= OTP_MAX_ATTEMPTS
              ? "max_attempts"
              : "not_found_or_expired"
        }
      });
      res.status(401).json({ error: "Invalid or expired login code" });
      return;
    }

    const matches = verifyOtpHash(email, code, otp.codeHash, deps.config.otpPepper);
    if (!matches) {
      await deps.authStore.incrementOtpAttempts(otp.id);
      await deps.authStore.recordAudit({
        orgId: null,
        actorUserId: null,
        action: "auth.otp.failed",
        targetType: "auth_otp",
        targetId: otp.id,
        meta: { reason: "invalid_code" }
      });
      res.status(401).json({ error: "Invalid or expired login code" });
      return;
    }

    const refreshToken = generateRefreshToken();
    const refreshHash = hashRefreshToken(refreshToken);
    const refreshExpiresAt = new Date(now().getTime() + REFRESH_TOKEN_TTL_SECONDS * 1000);
    const clientIp = extractClientIp(req);
    const userAgent = req.get("user-agent") ?? null;

    const loginResult = await deps.authStore.consumeOtpAndLogin({
      otpId: otp.id,
      email,
      refreshHash,
      refreshExpiresAt,
      userAgent,
      ip: clientIp
    });

    if (!loginResult) {
      await deps.authStore.recordAudit({
        orgId: null,
        actorUserId: null,
        action: "auth.otp.failed",
        targetType: "auth_otp",
        targetId: otp.id,
        meta: { reason: "consume_rejected" }
      });
      res.status(401).json({ error: "Invalid or expired login code" });
      return;
    }

    const { token: accessToken, expiresAt } = await signAccessToken(
      {
        sub: loginResult.user.id,
        org: loginResult.org.id,
        role: loginResult.org.role,
        sid: loginResult.sessionId
      },
      deps.config.jwtPrivateKey,
      { now: now() }
    );
    const csrfToken = generateCsrfToken();

    setAuthCookies(res, { accessToken, refreshToken, csrfToken });

    await deps.authStore.recordAudit({
      orgId: loginResult.org.id,
      actorUserId: loginResult.user.id,
      action: "auth.otp.verified",
      targetType: "session",
      targetId: loginResult.sessionId,
      meta: {}
    });

    const responseBody: AuthVerifyResult = {
      user: loginResult.user,
      org: loginResult.org,
      csrfToken,
      expiresAt
    };
    res.status(200).json(responseBody);
  });

  router.post(
    "/refresh",
    deps.authMiddleware.requireCsrf,
    async (req: Request, res: Response): Promise<void> => {
      const cookies = parseCookies(req.headers.cookie);
      const refreshToken = cookies[REFRESH_COOKIE_NAME];
      if (!refreshToken || refreshToken.length === 0) {
        clearAuthCookies(res);
        res.status(401).json({ error: "Refresh token required" });
        return;
      }

      const refreshHash = hashRefreshToken(refreshToken);
      const newRefreshToken = generateRefreshToken();
      const newRefreshHash = hashRefreshToken(newRefreshToken);
      const newExpiresAt = new Date(now().getTime() + REFRESH_TOKEN_TTL_SECONDS * 1000);
      const clientIp = extractClientIp(req);
      const userAgent = req.get("user-agent") ?? null;

      const rotation = await deps.authStore.rotateSession({
        refreshHash,
        newRefreshHash,
        newExpiresAt,
        userAgent,
        ip: clientIp
      });

      if (rotation.status === "reuse_detected") {
        await deps.authStore.recordAudit({
          orgId: rotation.orgId,
          actorUserId: rotation.userId,
          action: "auth.session.reuse_detected",
          targetType: "session_family",
          targetId: rotation.familyId,
          meta: {}
        });
        clearAuthCookies(res);
        res.status(401).json({ error: "Session revoked due to token reuse" });
        return;
      }

      if (rotation.status === "invalid") {
        clearAuthCookies(res);
        res.status(401).json({ error: "Invalid or expired refresh token" });
        return;
      }

      const { token: accessToken, expiresAt } = await signAccessToken(
        {
          sub: rotation.userId,
          org: rotation.orgId,
          role: rotation.role,
          sid: rotation.sessionId
        },
        deps.config.jwtPrivateKey,
        { now: now() }
      );
      const csrfToken = generateCsrfToken();

      setAuthCookies(res, {
        accessToken,
        refreshToken: newRefreshToken,
        csrfToken
      });

      await deps.authStore.recordAudit({
        orgId: rotation.orgId,
        actorUserId: rotation.userId,
        action: "auth.session.refreshed",
        targetType: "session",
        targetId: rotation.sessionId,
        meta: {}
      });

      res.status(200).json({
        ok: true,
        csrfToken,
        expiresAt
      });
    }
  );

  router.post(
    "/logout",
    deps.authMiddleware.requireAuth,
    deps.authMiddleware.requireCsrf,
    async (req: Request, res: Response): Promise<void> => {
      const auth = (req as AuthenticatedRequest).auth;
      if (!auth) {
        res.status(401).json({ error: "Authentication required" });
        return;
      }

      await deps.authStore.revokeSessionFamily(
        auth.claims.sid,
        auth.claims.sub,
        auth.claims.org
      );

      await deps.authStore.recordAudit({
        orgId: auth.claims.org,
        actorUserId: auth.claims.sub,
        action: "auth.session.logged_out",
        targetType: "session",
        targetId: auth.claims.sid,
        meta: {}
      });

      clearAuthCookies(res);
      res.status(200).json({ ok: true });
    }
  );

  return router;
}
