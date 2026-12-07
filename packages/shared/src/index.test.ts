import { describe, expect, it } from "vitest";
import {
  CHANGE_REASON_CODES,
  createWorkspaceHealth,
  hasMinimumRole,
  ORG_ROLE_RANK,
  PATCHWIRE_APP_NAME,
  type ChangeReasonCode,
  type DiffSpecJobPayload,
  type OrgRole,
  type ScanRepoJobPayload,
  type SpecChangeDetail,
  type SpecSnapshotRecord,
  type VendorChangeRecord,
  type VendorChangesResponse,
  type VendorListResponse,
  type VendorRecord
} from "./index.js";

describe("@patchwire/shared", () => {
  it("exports app name and health helper", () => {
    const health = createWorkspaceHealth("shared");
    expect(PATCHWIRE_APP_NAME).toBe("patchwire");
    expect(health).toEqual({
      app: "patchwire",
      service: "shared",
      ok: true
    });
  });

  it("enforces role hierarchy across all org role pairs", () => {
    const roles: readonly OrgRole[] = ["viewer", "member", "admin", "owner"];

    for (const actual of roles) {
      for (const required of roles) {
        const expected = ORG_ROLE_RANK[actual] >= ORG_ROLE_RANK[required];
        expect(hasMinimumRole(actual, required)).toBe(expected);
      }
    }

    expect(hasMinimumRole("owner", "owner")).toBe(true);
    expect(hasMinimumRole("owner", "viewer")).toBe(true);
    expect(hasMinimumRole("admin", "owner")).toBe(false);
    expect(hasMinimumRole("admin", "admin")).toBe(true);
    expect(hasMinimumRole("member", "admin")).toBe(false);
    expect(hasMinimumRole("member", "member")).toBe(true);
    expect(hasMinimumRole("viewer", "member")).toBe(false);
    expect(hasMinimumRole("viewer", "viewer")).toBe(true);
  });

  it("exports all Phase 2 change reason codes and spec/queue/API contracts", () => {
    const expectedCodes: readonly ChangeReasonCode[] = [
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
    ];

    expect(CHANGE_REASON_CODES).toEqual(expectedCodes);
    expect(new Set(CHANGE_REASON_CODES).size).toBe(expectedCodes.length);

    const vendor: VendorRecord = {
      id: "00000000-0000-0000-0000-000000000001",
      slug: "stripe",
      name: "Stripe",
      specUrl: "https://raw.githubusercontent.com/stripe/openapi/master/openapi/spec3.json",
      changelogUrl: "https://docs.stripe.com/changelog",
      specFormat: "openapi",
      pollIntervalMin: 30,
      etag: "\"abc123\"",
      lastPolledAt: "2026-12-07T08:00:00.000Z"
    };

    const snapshot: SpecSnapshotRecord = {
      id: "00000000-0000-0000-0000-000000000002",
      vendorId: vendor.id,
      versionLabel: "2026-09-30.clover",
      contentHash: "sha256:deadbeef",
      storagePath: "stripe/2026-12-07T08-00-00Z.json",
      fetchedAt: "2026-12-07T08:00:00.000Z"
    };

    const detail: SpecChangeDetail = {
      source: "openapi",
      reason: "required_parameter_added",
      summary: "Required query parameter expand added",
      before: undefined,
      after: { name: "expand", required: true },
      location: "paths./v1/charges.post.parameters[0]",
      confidence: 1
    };

    const change: VendorChangeRecord = {
      id: "00000000-0000-0000-0000-000000000003",
      vendorId: vendor.id,
      fromSnapshotId: null,
      toSnapshotId: snapshot.id,
      kind: "breaking",
      method: "POST",
      path: "/v1/charges",
      operationId: "PostCharges",
      detail,
      detectedAt: "2026-12-07T08:01:00.000Z"
    };

    const diffJob: DiffSpecJobPayload = {
      type: "diff_spec",
      vendorId: vendor.id,
      fromSnapshotId: null,
      toSnapshotId: snapshot.id
    };

    const scanJob: ScanRepoJobPayload = {
      type: "scan_repo",
      orgId: "00000000-0000-0000-0000-000000000004",
      repoId: "00000000-0000-0000-0000-000000000005",
      changeId: change.id,
      scanId: "00000000-0000-0000-0000-000000000006"
    };

    const listResponse: VendorListResponse = {
      vendors: [{ ...vendor, latestSnapshot: snapshot }]
    };

    const changesResponse: VendorChangesResponse = {
      vendor,
      changes: [change]
    };

    expect(diffJob.type).toBe("diff_spec");
    expect(scanJob.type).toBe("scan_repo");
    expect(listResponse.vendors).toHaveLength(1);
    expect(changesResponse.changes[0]?.detail.reason).toBe("required_parameter_added");
  });
});
