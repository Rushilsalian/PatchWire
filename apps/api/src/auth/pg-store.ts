import type { OrgRole, Plan, UserStatus } from "@patchwire/shared";
import { type PoolLike, withOrgTx } from "../db/tx.js";
import { normalizeEmail } from "./otp.js";
import type {
  AuditLogInput,
  AuthStore,
  ConsumeOtpAndLoginInput,
  ConsumeOtpAndLoginResult,
  CreateOtpInput,
  OtpCountResult,
  OtpRecord,
  RotateSessionInput,
  RotateSessionResult
} from "./store.js";

interface CountRecentOtpsRow {
  readonly email_count: string | number;
  readonly ip_count: string | number;
}

interface CreateOtpRow {
  readonly otp_id?: string | undefined;
  readonly id?: string | undefined;
}

interface GetLatestOtpRow {
  readonly id: string;
  readonly email: string;
  readonly code_hash: string;
  readonly attempts: number;
  readonly expires_at: Date | string;
  readonly consumed_at: Date | string | null;
  readonly created_at: Date | string;
}

interface IncrementOtpAttemptsRow {
  readonly attempts: number;
}

interface ConsumeOtpAndLoginRow {
  readonly user_id: string;
  readonly user_email?: string | undefined;
  readonly email?: string | undefined;
  readonly user_name?: string | null | undefined;
  readonly name?: string | null | undefined;
  readonly user_status?: UserStatus | undefined;
  readonly status?: UserStatus | undefined;
  readonly org_id: string;
  readonly org_name: string;
  readonly org_slug: string;
  readonly org_plan: Plan;
  readonly org_role: OrgRole;
  readonly session_id: string;
  readonly family_id: string;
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

interface CheckSessionRow {
  readonly active?: boolean | undefined;
  readonly is_active?: boolean | undefined;
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
}

/**
 * Postgres-backed `AuthStore` executing every query inside `withOrgTx`
 * and delegating privileged auth state transitions to `noesis_patchwire_auth_*` routines.
 */
export class PgAuthStore implements AuthStore {
  private readonly pool: PoolLike;

  public constructor(pool: PoolLike) {
    this.pool = pool;
  }

  public async countRecentOtps(
    email: string,
    ip: string | null,
    windowSeconds: number
  ): Promise<OtpCountResult> {
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<CountRecentOtpsRow>(
        "SELECT * FROM noesis_patchwire_auth_count_recent_otps($1, $2, $3)",
        [normalizeEmail(email), ip, windowSeconds]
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
        "SELECT * FROM noesis_patchwire_auth_create_otp($1, $2, $3, $4)",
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

  public async getLatestOtp(email: string): Promise<OtpRecord | null> {
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<GetLatestOtpRow>(
        "SELECT * FROM noesis_patchwire_auth_get_latest_otp($1)",
        [normalizeEmail(email)]
      );
      const row = res.rows[0];
      if (!row) {
        return null;
      }
      return {
        id: row.id,
        email: row.email,
        codeHash: row.code_hash,
        attempts: Number(row.attempts),
        expiresAt: toDate(row.expires_at),
        consumedAt: row.consumed_at === null ? null : toDate(row.consumed_at),
        createdAt: toDate(row.created_at)
      };
    });
  }

  public async incrementOtpAttempts(otpId: string): Promise<{ attempts: number }> {
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<IncrementOtpAttemptsRow>(
        "SELECT * FROM noesis_patchwire_auth_increment_otp_attempts($1)",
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
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<ConsumeOtpAndLoginRow>(
        "SELECT * FROM noesis_patchwire_auth_consume_otp_and_login($1, $2, $3, $4, $5, $6)",
        [
          input.otpId,
          normalizeEmail(input.email),
          input.refreshHash,
          input.refreshExpiresAt.toISOString(),
          input.userAgent,
          input.ip
        ]
      );
      const row = res.rows[0];
      if (!row) {
        return null;
      }
      const userEmail = row.user_email ?? row.email ?? normalizeEmail(input.email);
      const userName = row.user_name ?? row.name ?? null;
      const userStatus: UserStatus = row.user_status ?? row.status ?? "active";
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
          role: row.org_role
        },
        sessionId: row.session_id,
        familyId: row.family_id
      };
    });
  }

  public async rotateSession(input: RotateSessionInput): Promise<RotateSessionResult> {
    return withOrgTx(this.pool, { userId: null, orgId: null }, async (client) => {
      const res = await client.query<RotateSessionRow>(
        "SELECT * FROM noesis_patchwire_auth_rotate_session($1, $2, $3, $4, $5)",
        [
          input.refreshHash,
          input.newRefreshHash,
          input.newExpiresAt.toISOString(),
          input.userAgent,
          input.ip
        ]
      );
      const row = res.rows[0];
      if (!row) {
        return { status: "invalid" };
      }

      const status = row.outcome ?? row.status;
      if (status === "reuse_detected" && row.family_id && row.user_id && row.org_id) {
        return {
          status: "reuse_detected",
          familyId: row.family_id,
          userId: row.user_id,
          orgId: row.org_id
        };
      }

      if (
        status === "rotated" &&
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

  public async isSessionActive(
    sessionId: string,
    userId: string,
    orgId: string
  ): Promise<boolean> {
    return withOrgTx(this.pool, { userId, orgId }, async (client) => {
      const res = await client.query<CheckSessionRow>(
        "SELECT * FROM noesis_patchwire_auth_check_session($1, $2, $3)",
        [sessionId, userId, orgId]
      );
      const row = res.rows[0];
      return Boolean(row?.active ?? row?.is_active ?? false);
    });
  }

  public async recordAudit(event: AuditLogInput): Promise<void> {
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
