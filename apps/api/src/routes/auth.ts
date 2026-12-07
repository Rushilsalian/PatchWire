import { Router, type NextFunction, type Request, type Response } from "express";
import { z } from "zod";
import type { AuthVerifyResult, OtpRequestResult, SessionClaims } from "@patchwire/shared";
import type { ApiConfig } from "../config.js";
import type { Mailer } from "../mail/mailer.js";
import { renderOtpLoginEmail } from "../mail/templates/otp-login.js";
import { signAccessToken, verifyAccessToken } from "../auth/jwt.js";
import { extractAccessToken, type AuthMiddleware } from "../auth/middleware.js";
import {
  InMemoryOtpRateLimiter,
  OTP_MAX_ATTEMPTS,
  OTP_RATE_LIMIT_EMAIL_PER_HOUR,
  OTP_RATE_LIMIT_IP_PER_HOUR,
  OTP_RATE_WINDOW_SECONDS,
  OTP_TTL_SECONDS,
  type OtpRateLimiter,
  generateOtpCode,
  hashOtpCode,
  normalizeEmail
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

const OTP_VERIFY_LIMIT_EMAIL_PER_HOUR = 10;
const OTP_VERIFY_LIMIT_IP_PER_HOUR = 30;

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
  readonly verifyRateLimiter?: OtpRateLimiter | undefined;
  readonly now?: (() => Date) | undefined;
}

function extractClientIp(req: Request): string | null {
  const ip = req.ip ?? req.socket?.remoteAddress;
  if (!ip || ip.trim().length === 0) {
    return null;
  }
  return ip.trim();
}

/**
 * Creates the `/auth` Express router implementing passwordless email-OTP login,
 * EdDSA + rotating refresh token sessions, CSRF protection, and family revocation.
 */
export function createAuthRouter(deps: AuthRouterDeps): Router {
  const router = Router();
  const now = deps.now ?? (() => new Date());
  const verifyRateLimiter =
    deps.verifyRateLimiter ??
    new InMemoryOtpRateLimiter({
      maxPerEmail: OTP_VERIFY_LIMIT_EMAIL_PER_HOUR,
      maxPerIp: OTP_VERIFY_LIMIT_IP_PER_HOUR,
      windowMs: OTP_RATE_WINDOW_SECONDS * 1000,
      now: () => now().getTime()
    });

  router.use((_req: Request, res: Response, next: NextFunction): void => {
    res.setHeader("Cache-Control", "no-store");
    next();
  });

  router.post("/otp/request", async (req: Request, res: Response): Promise<void> => {
    const parsed = otpRequestBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Valid email is required" });
      return;
    }

    const email = normalizeEmail(parsed.data.email);
    const clientIp = extractClientIp(req);
    const currentNow = now();
    const code = generateOtpCode();
    const codeHash = hashOtpCode(email, code, deps.config.otpPepper);
    const expiresAt = new Date(currentNow.getTime() + OTP_TTL_SECONDS * 1000);

    let otpId: string;

    if (deps.otpRateLimiter) {
      const rateDecision = await deps.otpRateLimiter.checkAndConsume(email, clientIp);
      if (!rateDecision.allowed) {
        if (rateDecision.retryAfterSeconds !== undefined) {
          res.setHeader("Retry-After", String(rateDecision.retryAfterSeconds));
        }
        res.status(429).json({ error: "Too many login code requests. Try again later." });
        return;
      }
      const created = await deps.authStore.createOtp({
        email,
        codeHash,
        ip: clientIp,
        expiresAt
      });
      otpId = created.otpId;
      await deps.authStore.recordAudit({
        orgId: null,
        actorUserId: null,
        action: "auth.otp.sent",
        targetType: "auth_otp",
        targetId: otpId,
        meta: clientIp ? { ip: clientIp } : {}
      });
    } else {
      const since = new Date(currentNow.getTime() - OTP_RATE_WINDOW_SECONDS * 1000);
      const atomicDecision = await deps.authStore.requestOtpAtomic({
        email,
        codeHash,
        ip: clientIp,
        since,
        expiresAt,
        emailLimit: OTP_RATE_LIMIT_EMAIL_PER_HOUR,
        ipLimit: OTP_RATE_LIMIT_IP_PER_HOUR
      });
      if (!atomicDecision.allowed) {
        res.setHeader("Retry-After", String(atomicDecision.retryAfterSeconds));
        res.status(429).json({ error: "Too many login code requests. Try again later." });
        return;
      }
      otpId = atomicDecision.otpId;
    }

    const emailContent = renderOtpLoginEmail({ code, expiresInMinutes: 10 });
    try {
      await deps.mailer.sendMail({
        to: email,
        subject: emailContent.subject,
        text: emailContent.text,
        html: emailContent.html
      });
    } catch {
      await deps.authStore.markOtpDeliveryFailed(otpId, clientIp);
    }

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
    const clientIp = extractClientIp(req);

    const verifyRateDecision = await verifyRateLimiter.checkAndConsume(email, clientIp);
    if (!verifyRateDecision.allowed) {
      if (verifyRateDecision.retryAfterSeconds !== undefined) {
        res.setHeader("Retry-After", String(verifyRateDecision.retryAfterSeconds));
      }
      res.status(429).json({ error: "Too many verification attempts. Try again later." });
      return;
    }

    const codeHash = hashOtpCode(email, code, deps.config.otpPepper);
    const refreshToken = generateRefreshToken();
    const refreshHash = hashRefreshToken(refreshToken);
    const currentNow = now();
    const refreshExpiresAt = new Date(currentNow.getTime() + REFRESH_TOKEN_TTL_SECONDS * 1000);
    const userAgent = req.get("user-agent") ?? null;

    const loginResult = await deps.authStore.verifyOtpAndLoginAtomic({
      email,
      codeHash,
      refreshHash,
      userAgent,
      ip: clientIp,
      refreshExpiresAt,
      maxAttempts: OTP_MAX_ATTEMPTS
    });

    if (!loginResult) {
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
      { now: currentNow }
    );
    const csrfToken = generateCsrfToken();

    setAuthCookies(res, { accessToken, refreshToken, csrfToken });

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
      const currentNow = now();
      const newExpiresAt = new Date(currentNow.getTime() + REFRESH_TOKEN_TTL_SECONDS * 1000);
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
        { now: currentNow }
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
    deps.authMiddleware.requireCsrf,
    async (req: Request, res: Response): Promise<void> => {
      const accessToken = extractAccessToken(req);
      if (accessToken) {
        let claims: SessionClaims | null = null;
        try {
          claims = await verifyAccessToken(accessToken, deps.config.jwtPublicKey, {
            currentDate: now()
          });
        } catch {
          claims = null;
        }

        if (claims) {
          const active = deps.authStore.getActiveSessionRole
            ? (await deps.authStore.getActiveSessionRole(claims.sid, claims.sub, claims.org)).active
            : await deps.authStore.isSessionActive(claims.sid, claims.sub, claims.org);

          if (active) {
            await deps.authStore.revokeSessionFamily(
              claims.sid,
              claims.sub,
              claims.org
            );
            await deps.authStore.recordAudit({
              orgId: claims.org,
              actorUserId: claims.sub,
              action: "auth.session.logged_out",
              targetType: "session",
              targetId: claims.sid,
              meta: {}
            });
            clearAuthCookies(res);
            res.status(200).json({ ok: true });
            return;
          }
        }
      }

      const cookies = parseCookies(req.headers.cookie);
      const refreshToken = cookies[REFRESH_COOKIE_NAME];
      if (refreshToken && refreshToken.length > 0) {
        const revoked = await deps.authStore.revokeSessionByRefreshHash(
          hashRefreshToken(refreshToken)
        );
        if (revoked) {
          clearAuthCookies(res);
          res.status(200).json({ ok: true });
          return;
        }
      }

      clearAuthCookies(res);
      res.status(401).json({ error: "Authentication required" });
    }
  );

  return router;
}
