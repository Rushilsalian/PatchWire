import { describe, expect, it } from "vitest";
import { getWebAppHealth } from "./index.js";

describe("@patchwire/web", () => {
  it("reports workspace health using @patchwire/shared", () => {
    expect(getWebAppHealth()).toEqual({
      app: "patchwire",
      service: "web",
      ok: true
    });
  });
});
