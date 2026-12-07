import { describe, expect, it } from "vitest";
import { createWorkspaceHealth, PATCHWIRE_APP_NAME } from "./index.js";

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
});
