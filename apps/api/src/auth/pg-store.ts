import type { OrgRole, Plan, UserStatus } from "@patchwire/shared";
import { type PoolLike, withOrgTx } from "../db/tx.js";
import { OTP_MAX_ATTEMPTS, normalizeEmail } from "./otp.js";
import type {
  ActiveSessionRoleResult,
  AuditLogInput,
  AuthStore,
  ConsumeOtpAndLoginInput,
  ConsumeOtpAndLoginResult,
  CreateOtpInput,
  OtpCountResult,
  OtpRecord,
  RequestOtpAtomicInput,
  RequestOtpAtomicResult,
  RotateSessionInput,
  RotateSessionResult,
  VerifyOtpAndLoginAtomicInput
} from "./store.js";

const RPC_LOGGED_AUTH_ACTIONS = new Set<string>([
  "auth.otp.sent",
  "auth.otp.delivery_failed",
  "auth.otp.failed",
  "auth.otp.verified",
  "auth.session.refreshed",
  "auth.session.reuse_detected",
  "auth.session.logged_out"
]);

interface CountRecentOtpsRow {
  readonly email_count: string | number;
  readonly ip_count: string | number;
}

interface CreateOtpRow {
  readonly otp_id?: string | undefined;
  readonly id?: string | undefined;
}

interface RequestOtpRow {
  readonly allowed: boolean;
  readonly otp_id: string | null;
  readonly reason: string | null;
  readonly retry_after_seconds: number | string | null;
}

interface GetLatestOtpRow {
  readonly id: string;
  readonly email?: string | undefined;
  readonly code_hash: string;
  readonly attempts: number;
  readonly expires_at: Date | string;
  readonly consumed_at: Date | string | null;
  readonly created_at?: Date | string | undefined;
}

interface IncrementOtpAttemptsRow {
  readonly attempts: number | null;
}

interface ConsumeOtpAndLoginRow {
  readonly user_id: string | null;
  readonly user_email?: string | null | undefined;
  readonly email?: string | null | undefined;
  readonly user_name?: string | null | undefined;
  readonly name?: string | null | undefined;
  readonly user_status?: UserStatus | null | undefined;
  readonly status?: UserStatus | null | undefined;
  readonly org_id: string | null;
  readonly org_name: string | null;
  readonly org_slug: string | null;
  readonly org_plan: Plan | null;
  readonly role?: OrgRole | null | undefined;
  readonly org_role?: OrgRole | null | undefined;
  readonly session_id: string | null;
  readonly family_id: string | null;
}

interface RotateSessionRow {
  readonly outcome?: string | undefined;
  readonly status?: string | undefined;
  readonly session_id: string | null;
  readonly family_id: string | null;
  readonly user_id: string | null;
  readonly org_id: string | null;
  readonly role: OrgRole | null;
}

interface RevokeByRefreshRow {
  readonly revoked: boolean;
}

interface CheckSessionRow {
  readonly active?: boolean | undefined;
  readonly is_active?: boolean | undefined;
}

interface ActiveSessionRow {
  readonly active?: boolean | undefined;
  readonly is_active?: boolean | undefined;
  readonly role?: OrgRole | null | undefined;
}

export interface PgAuthStoreOptions {
  readonly now?: (() => Date) | undefined;
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
}

function mapLoginRow(
  row: ConsumeOtpAndLoginRow | undefined,
  fallbackEmail: string
): ConsumeOtpAndLoginResult | null {
  if (!row) {
    return null;
  }
  const role = row.role ?? row.org_role ?? null;
  const userStatus: UserStatus = row.user_status ?? row.status ?? "active";
  if (
    !row.user_id ||
    userStatus !== "active" ||
    !row.org_id ||
    !row.org_name ||
    !row.org_slug ||
    !row.org_plan ||
    !role ||
    !row.session_id ||
    !row.family_id
  ) {
    return null;
  }
  const userEmail = row.user_email ?? row.email ?? fallbackEmail;
  const userName = row.user_name ?? row.name ?? null;
  return {
    user: {
      id: row.user_id,
      email: userEmail,
      name: userName,
      status: userStatus
    },
    org: {
      id: row.org_id,
      name: row.org_name,
      slug: row.org_slug,
      plan: row.org_plan,
      role
    },
    sessionId: row.session_id,
    familyId: row.family_id
  };
}

/**
 * Postgres-backed `AuthStore` executing every query inside `withOrgTx`
 * and delegating privileged auth state transitions to `noesis_patchwire_auth_*` routines.
 */
export class PgAuthStore implements AuthStore {
  private readonly pool: PoolLike;
  private readonly now: () => Date;

  public constructor(pool: PoolLike, options: PgAuthStoreOptions = {}) {
    this.pool = pool;
    this.now = options.now ?? (() => new Date());
  }

  public async countRecentOtps(
    email: string,
    ip: string | null,
    windowSeconds: number
  ): Promise<OtpCountResult> {
    const sinceIso = new Date(this.now().getTime() - windowSeconds * 1000).toISOString();
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<CountRecentOtpsRow>(
        "SELECT * FROM noesis_patchwire_auth_count_recent_otps($1, $2, $3)",
        [normalizeEmail(email), ip, sinceIso]
      );
      const row = res.rows[0];
      return {
        emailCount: Number(row?.email_count ?? 0),
        ipCount: Number(row?.ip_count ?? 0)
      };
    });
  }

  public async createOtp(input: CreateOtpInput): Promise<{ otpId: string }> {
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<CreateOtpRow>(
        "SELECT noesis_patchwire_auth_create_otp($1, $2, $3, $4) AS otp_id",
        [
          normalizeEmail(input.email),
          input.codeHash,
          input.ip,
          input.expiresAt.toISOString()
        ]
      );
      const row = res.rows[0];
      const otpId = row?.otp_id ?? row?.id;
      if (!otpId) {
        throw new Error("Failed to create OTP record");
      }
      return { otpId };
    });
  }

  public async requestOtpAtomic(input: RequestOtpAtomicInput): Promise<RequestOtpAtomicResult> {
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<RequestOtpRow>(
        "SELECT * FROM noesis_patchwire_auth_request_otp($1, $2, $3, $4, $5, $6, $7)",
        [
          normalizeEmail(input.email),
          input.codeHash,
          input.ip,
          input.since.toISOString(),
          input.expiresAt.toISOString(),
          input.emailLimit,
          input.ipLimit
        ]
      );
      const row = res.rows[0];
      if (row?.allowed && row.otp_id) {
        return {
          allowed: true,
          otpId: row.otp_id
        };
      }

      const reason = row?.reason === "ip_limit" ? "ip_limit" : "email_limit";
      const retryAfterSeconds = Math.max(1, Number(row?.retry_after_seconds ?? 3600));
      return {
        allowed: false,
        reason,
        retryAfterSeconds
      };
    });
  }

  public async getLatestOtp(email: string): Promise<OtpRecord | null> {
    const normalized = normalizeEmail(email);
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<GetLatestOtpRow>(
        "SELECT * FROM noesis_patchwire_auth_get_latest_otp($1)",
        [normalized]
      );
      const row = res.rows[0];
      if (!row) {
        return null;
      }
      return {
        id: row.id,
        email: row.email ?? normalized,
        codeHash: row.code_hash,
        attempts: Number(row.attempts),
        expiresAt: toDate(row.expires_at),
        consumedAt: row.consumed_at === null ? null : toDate(row.consumed_at),
        createdAt: row.created_at ? toDate(row.created_at) : this.now()
      };
    });
  }

  public async incrementOtpAttempts(otpId: string): Promise<{ attempts: number }> {
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<IncrementOtpAttemptsRow>(
        "SELECT noesis_patchwire_auth_increment_otp_attempts($1) AS attempts",
        [otpId]
      );
      const row = res.rows[0];
      return {
        attempts: Number(row?.attempts ?? 0)
      };
    });
  }

  public async consumeOtpAndLogin(
    input: ConsumeOtpAndLoginInput
  ): Promise<ConsumeOtpAndLoginResult | null> {
    const normalized = normalizeEmail(input.email);
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<ConsumeOtpAndLoginRow>(
        "SELECT * FROM noesis_patchwire_auth_consume_otp_and_login($1, $2, $3, $4, $5, $6)",
        [
          input.otpId,
          normalized,
          input.refreshHash,
          input.userAgent,
          input.ip,
          input.refreshExpiresAt.toISOString()
        ]
      );
      return mapLoginRow(res.rows[0], normalized);
    });
  }

  public async verifyOtpAndLoginAtomic(
    input: VerifyOtpAndLoginAtomicInput
  ): Promise<ConsumeOtpAndLoginResult | null> {
    const normalized = normalizeEmail(input.email);
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<ConsumeOtpAndLoginRow>(
        "SELECT * FROM noesis_patchwire_auth_verify_otp_and_login($1, $2, $3, $4, $5, $6, $7)",
        [
          normalized,
          input.codeHash,
          input.refreshHash,
          input.userAgent,
          input.ip,
          input.refreshExpiresAt.toISOString(),
          input.maxAttempts ?? OTP_MAX_ATTEMPTS
        ]
      );
      return mapLoginRow(res.rows[0], normalized);
    });
  }

  public async markOtpDeliveryFailed(otpId: string, ip: string | null): Promise<void> {
    await withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      await client.query("SELECT noesis_patchwire_auth_mark_otp_delivery_failed($1, $2)", [
        otpId,
        ip
      ]);
    });
  }

  public async rotateSession(input: RotateSessionInput): Promise<RotateSessionResult> {
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<RotateSessionRow>(
        "SELECT * FROM noesis_patchwire_auth_rotate_session($1, $2, $3, $4, $5)",
        [
          input.refreshHash,
          input.newRefreshHash,
          input.userAgent,
          input.ip,
          input.newExpiresAt.toISOString()
        ]
      );
      const row = res.rows[0];
      if (!row) {
        return { status: "invalid" };
      }

      const status = row.outcome ?? row.status;
      if (
        (status === "reused" || status === "reuse_detected") &&
        row.family_id &&
        row.user_id &&
        row.org_id
      ) {
        return {
          status: "reuse_detected",
          familyId: row.family_id,
          userId: row.user_id,
          orgId: row.org_id
        };
      }

      if (
        (status === "ok" || status === "rotated") &&
        row.session_id &&
        row.family_id &&
        row.user_id &&
        row.org_id &&
        row.role
      ) {
        return {
          status: "rotated",
          sessionId: row.session_id,
          familyId: row.family_id,
          userId: row.user_id,
          orgId: row.org_id,
          role: row.role
        };
      }

      return { status: "invalid" };
    });
  }

  public async revokeSessionFamily(
    sessionId: string,
    userId: string,
    orgId: string
  ): Promise<void> {
    await withOrgTx(this.pool, { userId, orgId }, async (client) => {
      await client.query("SELECT noesis_patchwire_auth_revoke_family($1, $2, $3)", [
        sessionId,
        userId,
        orgId
      ]);
    });
  }

  public async revokeSessionByRefreshHash(refreshHash: string): Promise<boolean> {
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<RevokeByRefreshRow>(
        "SELECT noesis_patchwire_auth_revoke_by_refresh_hash($1) AS revoked",
        [refreshHash]
      );
      return Boolean(res.rows[0]?.revoked ?? false);
    });
  }

  public async isSessionActive(
    sessionId: string,
    userId: string,
    orgId: string
  ): Promise<boolean> {
    return withOrgTx(this.pool, { userId, orgId }, async (client) => {
      const res = await client.query<CheckSessionRow>(
        "SELECT noesis_patchwire_auth_check_session($1, $2, $3) AS active",
        [sessionId, userId, orgId]
      );
      const row = res.rows[0];
      return Boolean(row?.active ?? row?.is_active ?? false);
    });
  }

  public async getActiveSessionRole(
    sessionId: string,
    userId: string,
    orgId: string
  ): Promise<ActiveSessionRoleResult> {
    return withOrgTx(this.pool, { userId, orgId }, async (client) => {
      const res = await client.query<ActiveSessionRow>(
        "SELECT * FROM noesis_patchwire_auth_get_active_session($1, $2, $3)",
        [sessionId, userId, orgId]
      );
      const row = res.rows[0];
      const active = Boolean(row?.active ?? row?.is_active ?? false);
      if (!active) {
        return { active: false };
      }
      return row?.role ? { active: true, role: row.role } : { active: true };
    });
  }

  public async recordAudit(event: AuditLogInput): Promise<void> {
    // Auth RPCs already insert these audit events atomically inside SECURITY DEFINER
    // routines; direct INSERT with org_id = null would also fail noesis_app RLS.
    if (event.orgId === null || RPC_LOGGED_AUTH_ACTIONS.has(event.action)) {
      return;
    }

    await withOrgTx(
      this.pool,
      { userId: event.actorUserId, orgId: event.orgId },
      async (client) => {
        await client.query(
          `INSERT INTO noesis_patchwire_audit_log
            (org_id, actor_user_id, action, target_type, target_id, meta)
           VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
          [
            event.orgId,
            event.actorUserId,
            event.action,
            event.targetType ?? null,
            event.targetId ?? null,
            JSON.stringify(event.meta ?? {})
          ]
        );
      }
    );
  }
}
