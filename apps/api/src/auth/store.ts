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
  getLatestOtp(email: string): Promise<OtpRecord | null>;
  incrementOtpAttempts(otpId: string): Promise<{ attempts: number }>;
  consumeOtpAndLogin(input: ConsumeOtpAndLoginInput): Promise<ConsumeOtpAndLoginResult | null>;
  rotateSession(input: RotateSessionInput): Promise<RotateSessionResult>;
  revokeSessionFamily(sessionId: string, userId: string, orgId: string): Promise<void>;
  isSessionActive(sessionId: string, userId: string, orgId: string): Promise<boolean>;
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

  public async getLatestOtp(email: string): Promise<OtpRecord | null> {
    const normalized = normalizeEmail(email);
    const nowMs = this.now().getTime();

    for (let i = this.otps.length - 1; i >= 0; i -= 1) {
      const otp = this.otps[i];
      if (!otp) {
        continue;
      }
      if (otp.email === normalized && otp.consumedAt === null && otp.expiresAt.getTime() > nowMs) {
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

    let user = this.usersByEmail.get(normalized);
    if (user && user.status !== "active") {
      return null;
    }

    otp.consumedAt = currentNow;

    if (!user) {
      user = {
        id: crypto.randomUUID(),
        email: normalized,
        name: null,
        status: "active"
      };
      this.usersByEmail.set(normalized, user);
    }

    let membership = this.memberships.find((m) => m.userId === user.id);
    let org = membership ? this.orgsById.get(membership.orgId) : undefined;

    if (!membership || !org) {
      const orgId = crypto.randomUUID();
      const localPart = normalized.split("@")[0] || "workspace";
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
      refreshHash: input.refreshHash,
      expiresAt: input.refreshExpiresAt,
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

  public async isSessionActive(
    sessionId: string,
    userId: string,
    orgId: string
  ): Promise<boolean> {
    const session = this.sessionsById.get(sessionId);
    if (!session || session.userId !== userId || session.orgId !== orgId) {
      return false;
    }
    return session.revokedAt === null && session.expiresAt.getTime() > this.now().getTime();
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

  private revokeFamilyInternal(familyId: string, at: Date): void {
    for (const session of this.sessionsById.values()) {
      if (session.familyId === familyId && session.revokedAt === null) {
        session.revokedAt = at;
      }
    }
  }
}
