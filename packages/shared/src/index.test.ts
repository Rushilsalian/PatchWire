import { describe, expect, it } from "vitest";
import {
  createWorkspaceHealth,
  hasMinimumRole,
  ORG_ROLE_RANK,
  PATCHWIRE_APP_NAME,
  type OrgRole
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
});
