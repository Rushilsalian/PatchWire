import crypto from "node:crypto";
import type {
  AuditAction,
  AuthSessionOrg,
  AuthSessionUser,
  OrgRole,
  Plan,
  UserStatus
} from "@patchwire/shared";
import { OTP_MAX_ATTEMPTS, normalizeEmail } from "./otp.js";

const DUMMY_CODE_HASH = "0".repeat(64);

export interface OtpCountResult {
  readonly emailCount: number;
  readonly ipCount: number;
}

export interface CreateOtpInput {
  readonly email: string;
  readonly codeHash: string;
  readonly ip: string | null;
  readonly expiresAt: Date;
}

export interface RequestOtpAtomicInput {
  readonly email: string;
  readonly codeHash: string;
  readonly ip: string | null;
  readonly since: Date;
  readonly expiresAt: Date;
  readonly emailLimit: number;
  readonly ipLimit: number;
}

export type RequestOtpAtomicResult =
  | {
      readonly allowed: true;
      readonly otpId: string;
    }
  | {
      readonly allowed: false;
      readonly reason: "email_limit" | "ip_limit";
      readonly retryAfterSeconds: number;
    };

export interface VerifyOtpAndLoginAtomicInput {
  readonly email: string;
  readonly codeHash: string;
  readonly refreshHash: string;
  readonly userAgent: string | null;
  readonly ip: string | null;
  readonly refreshExpiresAt: Date;
  readonly maxAttempts?: number | undefined;
}

export interface OtpRecord {
  readonly id: string;
  readonly email: string;
  readonly codeHash: string;
  readonly attempts: number;
  readonly expiresAt: Date;
  readonly consumedAt: Date | null;
  readonly createdAt: Date;
}

export interface ConsumeOtpAndLoginInput {
  readonly otpId: string;
  readonly email: string;
  readonly refreshHash: string;
  readonly refreshExpiresAt: Date;
  readonly userAgent: string | null;
  readonly ip: string | null;
}

export interface ConsumeOtpAndLoginResult {
  readonly user: AuthSessionUser;
  readonly org: AuthSessionOrg;
  readonly sessionId: string;
  readonly familyId: string;
}

export interface RotateSessionInput {
  readonly refreshHash: string;
  readonly newRefreshHash: string;
  readonly newExpiresAt: Date;
  readonly userAgent: string | null;
  readonly ip: string | null;
}

export type RotateSessionResult =
  | {
      readonly status: "rotated";
      readonly sessionId: string;
      readonly familyId: string;
      readonly userId: string;
      readonly orgId: string;
      readonly role: OrgRole;
    }
  | {
      readonly status: "reuse_detected";
      readonly familyId: string;
      readonly userId: string;
      readonly orgId: string;
    }
  | {
      readonly status: "invalid";
    };

export interface ActiveSessionRoleResult {
  readonly active: boolean;
  readonly role?: OrgRole | undefined;
}

export interface AuditLogInput {
  readonly orgId: string | null;
  readonly actorUserId: string | null;
  readonly action: AuditAction;
  readonly targetType?: string | null | undefined;
  readonly targetId?: string | null | undefined;
  readonly meta?: Record<string, unknown> | undefined;
}

export interface AuthStore {
  countRecentOtps(email: string, ip: string | null, windowSeconds: number): Promise<OtpCountResult>;
  createOtp(input: CreateOtpInput): Promise<{ otpId: string }>;
  requestOtpAtomic(input: RequestOtpAtomicInput): Promise<RequestOtpAtomicResult>;
  getLatestOtp(email: string): Promise<OtpRecord | null>;
  incrementOtpAttempts(otpId: string): Promise<{ attempts: number }>;
  consumeOtpAndLogin(input: ConsumeOtpAndLoginInput): Promise<ConsumeOtpAndLoginResult | null>;
  verifyOtpAndLoginAtomic(
    input: VerifyOtpAndLoginAtomicInput
  ): Promise<ConsumeOtpAndLoginResult | null>;
  markOtpDeliveryFailed(otpId: string, ip: string | null): Promise<void>;
  rotateSession(input: RotateSessionInput): Promise<RotateSessionResult>;
  revokeSessionFamily(sessionId: string, userId: string, orgId: string): Promise<void>;
  revokeSessionByRefreshHash(refreshHash: string): Promise<boolean>;
  isSessionActive(sessionId: string, userId: string, orgId: string): Promise<boolean>;
  getActiveSessionRole?(
    sessionId: string,
    userId: string,
    orgId: string
  ): Promise<ActiveSessionRoleResult>;
  recordAudit(event: AuditLogInput): Promise<void>;
}

interface StoredOtp {
  id: string;
  email: string;
  codeHash: string;
  attempts: number;
  ip: string | null;
  expiresAt: Date;
  consumedAt: Date | null;
  createdAt: Date;
}

interface StoredUser {
  id: string;
  email: string;
  name: string | null;
  status: UserStatus;
}

interface StoredOrg {
  id: string;
  name: string;
  slug: string;
  plan: Plan;
}

interface StoredMembership {
  orgId: string;
  userId: string;
  role: OrgRole;
}

interface StoredSession {
  id: string;
  userId: string;
  orgId: string;
  familyId: string;
  rotatedFrom: string | null;
  refreshHash: string;
  expiresAt: Date;
  revokedAt: Date | null;
  createdAt: Date;
}

export interface StoredAuditEvent {
  readonly id: number;
  readonly orgId: string | null;
  readonly actorUserId: string | null;
  readonly action: AuditAction;
  readonly targetType: string | null;
  readonly targetId: string | null;
  readonly meta: Record<string, unknown>;
  readonly createdAt: Date;
}

export interface InMemoryAuthStoreOptions {
  readonly now?: (() => Date) | undefined;
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * In-memory `AuthStore` implementation mirroring the Postgres auth function semantics
 * for unit and HTTP route testing without a live database.
 */
export class InMemoryAuthStore implements AuthStore {
  private readonly now: () => Date;
  private readonly otps: StoredOtp[] = [];
  private readonly usersByEmail = new Map<string, StoredUser>();
  private readonly orgsById = new Map<string, StoredOrg>();
  private readonly memberships: StoredMembership[] = [];
  private readonly sessionsById = new Map<string, StoredSession>();
  private readonly sessionsByHash = new Map<string, StoredSession>();
  private readonly audits: StoredAuditEvent[] = [];
  private nextAuditId = 1;

  public constructor(options: InMemoryAuthStoreOptions = {}) {
    this.now = options.now ?? (() => new Date());
  }

  public getAuditEvents(): readonly StoredAuditEvent[] {
    return this.audits;
  }

  public seedUser(input: {
    email: string;
    name?: string | null;
    status?: UserStatus;
    orgName?: string;
    role?: OrgRole;
  }): { user: AuthSessionUser; org: AuthSessionOrg } {
    const email = normalizeEmail(input.email);
    const user: StoredUser = {
      id: crypto.randomUUID(),
      email,
      name: input.name ?? null,
      status: input.status ?? "active"
    };
    this.usersByEmail.set(email, user);

    const orgId = crypto.randomUUID();
    const org: StoredOrg = {
      id: orgId,
      name: input.orgName ?? "Seed Org",
      slug: `org-${orgId.slice(0, 8)}`,
      plan: "free"
    };
    this.orgsById.set(org.id, org);

    const role: OrgRole = input.role ?? "owner";
    this.memberships.push({ orgId: org.id, userId: user.id, role });

    return {
      user: { ...user },
      org: { ...org, role }
    };
  }

  public async countRecentOtps(
    email: string,
    ip: string | null,
    windowSeconds: number
  ): Promise<OtpCountResult> {
    const normalized = normalizeEmail(email);
    const cutoffMs = this.now().getTime() - windowSeconds * 1000;
    let emailCount = 0;
    let ipCount = 0;

    for (const otp of this.otps) {
      if (otp.createdAt.getTime() < cutoffMs) {
        continue;
      }
      if (otp.email === normalized) {
        emailCount += 1;
      }
      if (ip !== null && ip.length > 0 && otp.ip === ip) {
        ipCount += 1;
      }
    }

    return { emailCount, ipCount };
  }

  public async createOtp(input: CreateOtpInput): Promise<{ otpId: string }> {
    const otp: StoredOtp = {
      id: crypto.randomUUID(),
      email: normalizeEmail(input.email),
      codeHash: input.codeHash,
      attempts: 0,
      ip: input.ip,
      expiresAt: input.expiresAt,
      consumedAt: null,
      createdAt: this.now()
    };
    this.otps.push(otp);
    return { otpId: otp.id };
  }

  public async requestOtpAtomic(input: RequestOtpAtomicInput): Promise<RequestOtpAtomicResult> {
    const normalized = normalizeEmail(input.email);
    const currentMs = this.now().getTime();
    const sinceMs = input.since.getTime();
    const windowMs = Math.max(1000, currentMs - sinceMs);

    let emailCount = 0;
    let oldestEmailMs: number | undefined;
    let ipCount = 0;
    let oldestIpMs: number | undefined;

    for (const otp of this.otps) {
      const createdMs = otp.createdAt.getTime();
      if (createdMs < sinceMs) {
        continue;
      }
      if (otp.email === normalized) {
        emailCount += 1;
        if (oldestEmailMs === undefined || createdMs < oldestEmailMs) {
          oldestEmailMs = createdMs;
        }
      }
      if (input.ip !== null && input.ip.length > 0 && otp.ip === input.ip) {
        ipCount += 1;
        if (oldestIpMs === undefined || createdMs < oldestIpMs) {
          oldestIpMs = createdMs;
        }
      }
    }

    if (emailCount >= input.emailLimit) {
      const remainingMs =
        oldestEmailMs !== undefined
          ? Math.max(1000, oldestEmailMs + windowMs - currentMs)
          : windowMs;
      return {
        allowed: false,
        reason: "email_limit",
        retryAfterSeconds: Math.ceil(remainingMs / 1000)
      };
    }

    if (input.ip !== null && input.ip.length > 0 && ipCount >= input.ipLimit) {
      const remainingMs =
        oldestIpMs !== undefined
          ? Math.max(1000, oldestIpMs + windowMs - currentMs)
          : windowMs;
      return {
        allowed: false,
        reason: "ip_limit",
        retryAfterSeconds: Math.ceil(remainingMs / 1000)
      };
    }

    const { otpId } = await this.createOtp({
      email: normalized,
      codeHash: input.codeHash,
      ip: input.ip,
      expiresAt: input.expiresAt
    });

    const user = this.usersByEmail.get(normalized);
    const membership = user ? this.memberships.find((m) => m.userId === user.id) : undefined;
    await this.recordAudit({
      orgId: membership?.orgId ?? null,
      actorUserId: user?.id ?? null,
      action: "auth.otp.sent",
      targetType: "auth_otp",
      targetId: otpId,
      meta: input.ip ? { ip: input.ip } : {}
    });

    return { allowed: true, otpId };
  }

  public async getLatestOtp(email: string): Promise<OtpRecord | null> {
    const normalized = normalizeEmail(email);

    for (let i = this.otps.length - 1; i >= 0; i -= 1) {
      const otp = this.otps[i];
      if (!otp) {
        continue;
      }
      if (otp.email === normalized) {
        return {
          id: otp.id,
          email: otp.email,
          codeHash: otp.codeHash,
          attempts: otp.attempts,
          expiresAt: otp.expiresAt,
          consumedAt: otp.consumedAt,
          createdAt: otp.createdAt
        };
      }
    }

    return null;
  }

  public async incrementOtpAttempts(otpId: string): Promise<{ attempts: number }> {
    const otp = this.otps.find((item) => item.id === otpId);
    if (!otp) {
      throw new Error(`OTP not found: ${otpId}`);
    }
    otp.attempts += 1;
    return { attempts: otp.attempts };
  }

  public async consumeOtpAndLogin(
    input: ConsumeOtpAndLoginInput
  ): Promise<ConsumeOtpAndLoginResult | null> {
    const normalized = normalizeEmail(input.email);
    const currentNow = this.now();
    const otp = this.otps.find((item) => item.id === input.otpId && item.email === normalized);

    if (
      !otp ||
      otp.consumedAt !== null ||
      otp.expiresAt.getTime() <= currentNow.getTime() ||
      otp.attempts >= OTP_MAX_ATTEMPTS
    ) {
      return null;
    }

    return this.completeOtpLogin(otp, normalized, input.refreshHash, input.refreshExpiresAt, currentNow);
  }

  public async verifyOtpAndLoginAtomic(
    input: VerifyOtpAndLoginAtomicInput
  ): Promise<ConsumeOtpAndLoginResult | null> {
    const normalized = normalizeEmail(input.email);
    const currentNow = this.now();
    const maxAttempts = input.maxAttempts ?? OTP_MAX_ATTEMPTS;

    let latestOtp: StoredOtp | undefined;
    for (let i = this.otps.length - 1; i >= 0; i -= 1) {
      const candidate = this.otps[i];
      if (candidate && candidate.email === normalized) {
        latestOtp = candidate;
        break;
      }
    }

    const hashMatches = constantTimeHexEqual(
      latestOtp?.codeHash ?? DUMMY_CODE_HASH,
      input.codeHash
    );

    if (
      !latestOtp ||
      latestOtp.consumedAt !== null ||
      latestOtp.expiresAt.getTime() <= currentNow.getTime() ||
      latestOtp.attempts >= maxAttempts
    ) {
      const user = this.usersByEmail.get(normalized);
      const membership = user ? this.memberships.find((m) => m.userId === user.id) : undefined;
      await this.recordAudit({
        orgId: membership?.orgId ?? null,
        actorUserId: user?.id ?? null,
        action: "auth.otp.failed",
        targetType: "auth_otp",
        targetId: latestOtp?.id ?? null,
        meta: {
          reason: !latestOtp
            ? "not_found"
            : latestOtp.consumedAt !== null
              ? "already_consumed"
              : latestOtp.expiresAt.getTime() <= currentNow.getTime()
                ? "expired"
                : "max_attempts"
        }
      });
      return null;
    }

    if (!hashMatches) {
      latestOtp.attempts += 1;
      const user = this.usersByEmail.get(normalized);
      const membership = user ? this.memberships.find((m) => m.userId === user.id) : undefined;
      await this.recordAudit({
        orgId: membership?.orgId ?? null,
        actorUserId: user?.id ?? null,
        action: "auth.otp.failed",
        targetType: "auth_otp",
        targetId: latestOtp.id,
        meta: { attempts: latestOtp.attempts, reason: "invalid_code" }
      });
      return null;
    }

    const result = this.completeOtpLogin(
      latestOtp,
      normalized,
      input.refreshHash,
      input.refreshExpiresAt,
      currentNow
    );
    if (!result) {
      const user = this.usersByEmail.get(normalized);
      const membership = user ? this.memberships.find((m) => m.userId === user.id) : undefined;
      await this.recordAudit({
        orgId: membership?.orgId ?? null,
        actorUserId: user?.id ?? null,
        action: "auth.otp.failed",
        targetType: "auth_otp",
        targetId: latestOtp.id,
        meta: { reason: "user_disabled" }
      });
      return null;
    }

    await this.recordAudit({
      orgId: result.org.id,
      actorUserId: result.user.id,
      action: "auth.otp.verified",
      targetType: "session",
      targetId: result.sessionId,
      meta: {}
    });

    return result;
  }

  public async markOtpDeliveryFailed(otpId: string, ip: string | null): Promise<void> {
    const otp = this.otps.find((item) => item.id === otpId);
    if (otp && otp.consumedAt === null) {
      otp.consumedAt = this.now();
    }
    const user = otp ? this.usersByEmail.get(otp.email) : undefined;
    const membership = user ? this.memberships.find((m) => m.userId === user.id) : undefined;
    await this.recordAudit({
      orgId: membership?.orgId ?? null,
      actorUserId: user?.id ?? null,
      action: "auth.otp.delivery_failed",
      targetType: "auth_otp",
      targetId: otpId,
      meta: ip ? { ip } : {}
    });
  }

  public async rotateSession(input: RotateSessionInput): Promise<RotateSessionResult> {
    const existing = this.sessionsByHash.get(input.refreshHash);
    if (!existing) {
      return { status: "invalid" };
    }

    const currentNow = this.now();
    const wasRotated = Array.from(this.sessionsById.values()).some(
      (s) => s.rotatedFrom === existing.id
    );

    if (wasRotated) {
      this.revokeFamilyInternal(existing.familyId, currentNow);
      return {
        status: "reuse_detected",
        familyId: existing.familyId,
        userId: existing.userId,
        orgId: existing.orgId
      };
    }

    if (existing.revokedAt !== null || existing.expiresAt.getTime() <= currentNow.getTime()) {
      return { status: "invalid" };
    }

    const membership = this.memberships.find(
      (m) => m.userId === existing.userId && m.orgId === existing.orgId
    );
    const user = Array.from(this.usersByEmail.values()).find((u) => u.id === existing.userId);
    if (!membership || !user || user.status !== "active") {
      return { status: "invalid" };
    }

    existing.revokedAt = currentNow;

    const newSessionId = crypto.randomUUID();
    const newSession: StoredSession = {
      id: newSessionId,
      userId: existing.userId,
      orgId: existing.orgId,
      familyId: existing.familyId,
      rotatedFrom: existing.id,
      refreshHash: input.newRefreshHash,
      expiresAt: input.newExpiresAt,
      revokedAt: null,
      createdAt: currentNow
    };
    this.sessionsById.set(newSession.id, newSession);
    this.sessionsByHash.set(newSession.refreshHash, newSession);

    return {
      status: "rotated",
      sessionId: newSession.id,
      familyId: newSession.familyId,
      userId: newSession.userId,
      orgId: newSession.orgId,
      role: membership.role
    };
  }

  public async revokeSessionFamily(
    sessionId: string,
    userId: string,
    orgId: string
  ): Promise<void> {
    const session = this.sessionsById.get(sessionId);
    if (!session || session.userId !== userId || session.orgId !== orgId) {
      return;
    }
    this.revokeFamilyInternal(session.familyId, this.now());
  }

  public async revokeSessionByRefreshHash(refreshHash: string): Promise<boolean> {
    const session = this.sessionsByHash.get(refreshHash);
    if (!session || session.revokedAt !== null) {
      return false;
    }
    this.revokeFamilyInternal(session.familyId, this.now());
    await this.recordAudit({
      orgId: session.orgId,
      actorUserId: session.userId,
      action: "auth.session.logged_out",
      targetType: "session_family",
      targetId: session.familyId,
      meta: { session_id: session.id }
    });
    return true;
  }

  public async isSessionActive(
    sessionId: string,
    userId: string,
    orgId: string
  ): Promise<boolean> {
    const state = await this.getActiveSessionRole(sessionId, userId, orgId);
    return state.active;
  }

  public async getActiveSessionRole(
    sessionId: string,
    userId: string,
    orgId: string
  ): Promise<ActiveSessionRoleResult> {
    const session = this.sessionsById.get(sessionId);
    if (!session || session.userId !== userId || session.orgId !== orgId) {
      return { active: false };
    }
    if (session.revokedAt !== null || session.expiresAt.getTime() <= this.now().getTime()) {
      return { active: false };
    }

    const user = Array.from(this.usersByEmail.values()).find((u) => u.id === userId);
    const membership = this.memberships.find(
      (m) => m.userId === userId && m.orgId === orgId
    );
    if (!user || user.status !== "active" || !membership) {
      return { active: false };
    }

    return { active: true, role: membership.role };
  }

  public async recordAudit(event: AuditLogInput): Promise<void> {
    this.audits.push({
      id: this.nextAuditId++,
      orgId: event.orgId,
      actorUserId: event.actorUserId,
      action: event.action,
      targetType: event.targetType ?? null,
      targetId: event.targetId ?? null,
      meta: event.meta ?? {},
      createdAt: this.now()
    });
  }

  private completeOtpLogin(
    otp: StoredOtp,
    normalizedEmail: string,
    refreshHash: string,
    refreshExpiresAt: Date,
    currentNow: Date
  ): ConsumeOtpAndLoginResult | null {
    let user = this.usersByEmail.get(normalizedEmail);
    if (user && user.status !== "active") {
      return null;
    }

    otp.consumedAt = currentNow;

    if (!user) {
      user = {
        id: crypto.randomUUID(),
        email: normalizedEmail,
        name: null,
        status: "active"
      };
      this.usersByEmail.set(normalizedEmail, user);
    }

    let membership = this.memberships.find((m) => m.userId === user.id);
    let org = membership ? this.orgsById.get(membership.orgId) : undefined;

    if (!membership || !org) {
      const orgId = crypto.randomUUID();
      const localPart = normalizedEmail.split("@")[0] || "workspace";
      const baseSlug = localPart.replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "org";
      org = {
        id: orgId,
        name: `${localPart}'s Workspace`,
        slug: `${baseSlug}-${orgId.slice(0, 8)}`,
        plan: "free"
      };
      this.orgsById.set(org.id, org);
      membership = {
        orgId: org.id,
        userId: user.id,
        role: "owner"
      };
      this.memberships.push(membership);
    }

    const sessionId = crypto.randomUUID();
    const familyId = crypto.randomUUID();
    const session: StoredSession = {
      id: sessionId,
      userId: user.id,
      orgId: org.id,
      familyId,
      rotatedFrom: null,
      refreshHash,
      expiresAt: refreshExpiresAt,
      revokedAt: null,
      createdAt: currentNow
    };
    this.sessionsById.set(session.id, session);
    this.sessionsByHash.set(session.refreshHash, session);

    return {
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        status: user.status
      },
      org: {
        id: org.id,
        name: org.name,
        slug: org.slug,
        plan: org.plan,
        role: membership.role
      },
      sessionId,
      familyId
    };
  }

  private revokeFamilyInternal(familyId: string, at: Date): void {
    for (const session of this.sessionsById.values()) {
      if (session.familyId === familyId && session.revokedAt === null) {
        session.revokedAt = at;
      }
    }
  }
}
