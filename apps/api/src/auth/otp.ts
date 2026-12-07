import crypto from "node:crypto";

export const OTP_TTL_SECONDS = 600;
export const OTP_MAX_ATTEMPTS = 5;
export const OTP_RATE_LIMIT_EMAIL_PER_HOUR = 3;
export const OTP_RATE_LIMIT_IP_PER_HOUR = 20;
export const OTP_RATE_WINDOW_SECONDS = 3600;

/**
 * Normalizes an email address for OTP storage, lookup, and HMAC binding.
 */
export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

/**
 * Generates a cryptographically random 6-digit zero-padded OTP code.
 */
export function generateOtpCode(): string {
  return crypto.randomInt(0, 1_000_000).toString().padStart(6, "0");
}

/**
 * Computes the server-peppered HMAC-SHA256 digest of a normalized email and 6-digit OTP code.
 */
export function hashOtpCode(email: string, code: string, pepper: string): string {
  return crypto
    .createHmac("sha256", pepper)
    .update(`${normalizeEmail(email)}:${code}`)
    .digest("hex");
}

/**
 * Constant-time comparison between a candidate OTP code and a stored HMAC-SHA256 digest.
 */
export function verifyOtpHash(
  email: string,
  code: string,
  expectedHash: string,
  pepper: string
): boolean {
  const actualHash = hashOtpCode(email, code, pepper);
  const actualBuf = Buffer.from(actualHash, "utf8");
  const expectedBuf = Buffer.from(expectedHash, "utf8");

  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export interface OtpRateLimitResult {
  readonly allowed: boolean;
  readonly reason?: "email_limit" | "ip_limit" | undefined;
  readonly retryAfterSeconds?: number | undefined;
}

export interface OtpRateLimiter {
  checkAndConsume(normalizedEmail: string, ip: string | null): Promise<OtpRateLimitResult>;
}

export interface InMemoryOtpRateLimiterOptions {
  readonly maxPerEmail?: number | undefined;
  readonly maxPerIp?: number | undefined;
  readonly windowMs?: number | undefined;
  readonly now?: (() => number) | undefined;
}

/**
 * Sliding-window in-memory rate limiter enforcing 3 OTP requests/hour per normalized
 * email and 20 OTP requests/hour per IP address.
 */
export class InMemoryOtpRateLimiter implements OtpRateLimiter {
  private readonly maxPerEmail: number;
  private readonly maxPerIp: number;
  private readonly windowMs: number;
  private readonly now: () => number;
  private readonly emailHits = new Map<string, number[]>();
  private readonly ipHits = new Map<string, number[]>();

  public constructor(options: InMemoryOtpRateLimiterOptions = {}) {
    this.maxPerEmail = options.maxPerEmail ?? OTP_RATE_LIMIT_EMAIL_PER_HOUR;
    this.maxPerIp = options.maxPerIp ?? OTP_RATE_LIMIT_IP_PER_HOUR;
    this.windowMs = options.windowMs ?? OTP_RATE_WINDOW_SECONDS * 1000;
    this.now = options.now ?? (() => Date.now());
  }

  public async checkAndConsume(
    normalizedEmail: string,
    ip: string | null
  ): Promise<OtpRateLimitResult> {
    const nowMs = this.now();
    const cutoff = nowMs - this.windowMs;
    const emailKey = normalizeEmail(normalizedEmail);

    const recentEmailHits = pruneWindow(this.emailHits.get(emailKey), cutoff);
    if (recentEmailHits.length >= this.maxPerEmail) {
      this.emailHits.set(emailKey, recentEmailHits);
      return {
        allowed: false,
        reason: "email_limit",
        retryAfterSeconds: computeRetryAfterSeconds(recentEmailHits[0], nowMs, this.windowMs)
      };
    }

    const ipKey = ip && ip.trim().length > 0 ? ip.trim() : null;
    const recentIpHits = ipKey ? pruneWindow(this.ipHits.get(ipKey), cutoff) : [];
    if (ipKey && recentIpHits.length >= this.maxPerIp) {
      this.ipHits.set(ipKey, recentIpHits);
      return {
        allowed: false,
        reason: "ip_limit",
        retryAfterSeconds: computeRetryAfterSeconds(recentIpHits[0], nowMs, this.windowMs)
      };
    }

    recentEmailHits.push(nowMs);
    this.emailHits.set(emailKey, recentEmailHits);

    if (ipKey) {
      recentIpHits.push(nowMs);
      this.ipHits.set(ipKey, recentIpHits);
    }

    return { allowed: true };
  }
}

function pruneWindow(entries: number[] | undefined, cutoffMs: number): number[] {
  if (!entries) {
    return [];
  }
  return entries.filter((ts) => ts > cutoffMs);
}

function computeRetryAfterSeconds(
  oldestTimestampMs: number | undefined,
  nowMs: number,
  windowMs: number
): number {
  if (oldestTimestampMs === undefined) {
    return Math.ceil(windowMs / 1000);
  }
  const remainingMs = Math.max(1000, oldestTimestampMs + windowMs - nowMs);
  return Math.ceil(remainingMs / 1000);
}
