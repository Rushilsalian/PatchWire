/**
 * Core domain enums and role hierarchy types matching docs/PRD.md.
 */

export type OrgRole = "owner" | "admin" | "member" | "viewer";

export const ORG_ROLE_RANK: Readonly<Record<OrgRole, number>> = {
  viewer: 0,
  member: 1,
  admin: 2,
  owner: 3
} as const;

/**
 * Returns true when `actual` meets or exceeds `required` in the org role hierarchy.
 */
export function hasMinimumRole(actual: OrgRole, required: OrgRole): boolean {
  return ORG_ROLE_RANK[actual] >= ORG_ROLE_RANK[required];
}

export type Plan = "free" | "team" | "business";

export type UserStatus = "active" | "disabled";

export type VendorSpecFormat = "openapi" | "changelog_only";

export type ChangeKind = "breaking" | "deprecation" | "additive";

export type InstallationStatus = "active" | "suspended" | "removed";

export type DetectedVia = "sdk_import" | "api_host" | "env_var" | "manual";

export type ScanStatus = "queued" | "running" | "done" | "failed";

export type FixRunStatus = "queued" | "running" | "verified" | "failed";

export type PullRequestState = "open" | "merged" | "closed";
