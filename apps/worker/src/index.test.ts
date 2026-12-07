import { describe, expect, it } from "vitest";
import { getWorkerServiceHealth } from "./index.js";

describe("@patchwire/worker", () => {
  it("reports worker and llm health", () => {
    expect(getWorkerServiceHealth()).toEqual({
      worker: { app: "patchwire", service: "worker", ok: true },
      llm: { app: "patchwire", service: "llm", ok: true }
    });
  });
});
