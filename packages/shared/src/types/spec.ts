import type { ChangeKind, VendorSpecFormat } from "./domain.js";

/**
 * Row contract for `public.noesis_patchwire_vendors`.
 */
export interface VendorRecord {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly specUrl: string | null;
  readonly changelogUrl: string | null;
  readonly specFormat: VendorSpecFormat;
  readonly pollIntervalMin: number;
  readonly etag: string | null;
  readonly lastPolledAt: string | null;
}

/**
 * Row contract for `public.noesis_patchwire_spec_snapshots`.
 */
export interface SpecSnapshotRecord {
  readonly id: string;
  readonly vendorId: string;
  readonly versionLabel: string | null;
  readonly contentHash: string;
  readonly storagePath: string;
  readonly fetchedAt: string;
}

/**
 * Machine-readable classification reasons stored in `noesis_patchwire_changes.detail.reason`.
 */
export const CHANGE_REASON_CODES = [
  "endpoint_removed",
  "operation_removed",
  "parameter_removed",
  "parameter_renamed",
  "required_parameter_added",
  "type_changed",
  "format_changed",
  "enum_value_removed",
  "response_field_removed",
  "required_request_field_added",
  "required_response_field_added",
  "operation_deprecated",
  "parameter_deprecated",
  "schema_property_deprecated",
  "endpoint_added",
  "operation_added",
  "optional_parameter_added",
  "optional_request_field_added",
  "optional_response_field_added",
  "enum_value_added",
  "changelog_entry"
] as const;

export type ChangeReasonCode = (typeof CHANGE_REASON_CODES)[number];

export type ChangeSource = "openapi" | "changelog";

/**
 * Structured audit payload stored in `noesis_patchwire_changes.detail`.
 */
export interface SpecChangeDetail {
  readonly source: ChangeSource;
  readonly reason: ChangeReasonCode;
  readonly summary: string;
  readonly before?: unknown;
  readonly after?: unknown;
  readonly location?: string | undefined;
  readonly confidence?: number | undefined;
  readonly changelogUrl?: string | undefined;
  readonly entryId?: string | undefined;
  readonly publishedAt?: string | undefined;
}

/**
 * Row contract for `public.noesis_patchwire_changes`.
 */
export interface VendorChangeRecord {
  readonly id: string;
  readonly vendorId: string;
  readonly fromSnapshotId: string | null;
  readonly toSnapshotId: string;
  readonly kind: ChangeKind;
  readonly method: string | null;
  readonly path: string | null;
  readonly operationId: string | null;
  readonly detail: SpecChangeDetail;
  readonly detectedAt: string;
}

/**
 * Queue payload enqueued by `spec-watch` onto `noesis_patchwire_jobs` (ADR-005).
 */
export interface DiffSpecJobPayload {
  readonly type: "diff_spec";
  readonly vendorId: string;
  readonly fromSnapshotId: string | null;
  readonly toSnapshotId: string;
}

/**
 * Queue payload enqueued per `(repo, change)` on `noesis_patchwire_jobs`.
 */
export interface ScanRepoJobPayload {
  readonly type: "scan_repo";
  readonly orgId: string;
  readonly repoId: string;
  readonly changeId: string;
  readonly scanId: string;
}

export type WorkerJobPayload = DiffSpecJobPayload | ScanRepoJobPayload;

/**
 * Vendor summary item returned by `GET /v1/vendors`.
 */
export interface VendorSummary extends VendorRecord {
  readonly latestSnapshot?: SpecSnapshotRecord | null | undefined;
}

/**
 * Response contract for `GET /v1/vendors`.
 */
export interface VendorListResponse {
  readonly vendors: readonly VendorSummary[];
}

/**
 * Response contract for `GET /v1/vendors/:slug/changes`.
 */
export interface VendorChangesResponse {
  readonly vendor: VendorRecord;
  readonly changes: readonly VendorChangeRecord[];
}
