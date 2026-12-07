import { describe, expect, it } from "vitest";
import { PATCHWIRE_APP_NAME } from "@patchwire/shared";
import { getApiServiceHealth } from "./index.js";

describe("@patchwire/api", () => {
  it("reports workspace health using @patchwire/shared", () => {
    const health = getApiServiceHealth();
    expect(health.app).toBe(PATCHWIRE_APP_NAME);
    expect(health).toEqual({
      app: "patchwire",
      service: "api",
      ok: true
    });
  });
});
