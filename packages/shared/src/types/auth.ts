import type { OrgRole, Plan, UserStatus } from "./domain.js";

/**
 * Access JWT payload claims (EdDSA, 15-minute TTL) per docs/PRD.md.
 */
export interface SessionClaims {
  readonly sub: string;
  readonly org: string;
  readonly role: OrgRole;
  readonly sid: string;
  readonly iat?: number | undefined;
  readonly exp?: number | undefined;
}

/**
 * Transaction-scoped Postgres session context applied via `set_config` for RLS.
 */
export interface OrgTxContext {
  readonly userId: string | null;
  readonly orgId: string | null;
}

export interface AuthSessionUser {
  readonly id: string;
  readonly email: string;
  readonly name: string | null;
  readonly status: UserStatus;
}

export interface AuthSessionOrg {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly plan: Plan;
  readonly role: OrgRole;
}

export interface AuthVerifyResult {
  readonly user: AuthSessionUser;
  readonly org: AuthSessionOrg;
  readonly csrfToken: string;
  readonly expiresAt: string;
}

export interface OtpRequestResult {
  readonly ok: boolean;
  readonly message: string;
  readonly expiresInSeconds: number;
}

export type AuthAuditAction =
  | "auth.otp.sent"
  | "auth.otp.verified"
  | "auth.otp.failed"
  | "auth.session.refreshed"
  | "auth.session.reuse_detected"
  | "auth.session.logged_out";

export type AuditAction = AuthAuditAction | `${string}.${string}`;
