import { describe, expect, it } from "vitest";
import { getLlmModuleHealth } from "./index.js";

describe("@patchwire/llm", () => {
  it("reports workspace health using @patchwire/shared", () => {
    expect(getLlmModuleHealth()).toEqual({
      app: "patchwire",
      service: "llm",
      ok: true
    });
  });
});
