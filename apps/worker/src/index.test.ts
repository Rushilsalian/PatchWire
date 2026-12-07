import { describe, expect, it } from "vitest";
import {
  InMemoryDiffSpecStore,
  diffOpenApiSpecs,
  getWorkerServiceHealth,
  parseUntrustedOpenApiSpec,
  processDiffSpecJob
} from "./index.js";

describe("@patchwire/worker", () => {
  it("reports healthy worker and llm module status", () => {
    const health = getWorkerServiceHealth();
    expect(health.worker.ok).toBe(true);
    expect(health.llm.ok).toBe(true);
  });

  it("blocks external $ref and oversized untrusted specs", async () => {
    const externalRefSpec = JSON.stringify({
      openapi: "3.0.3",
      info: { title: "Evil", version: "1.0.0" },
      paths: {
        "/v1/test": {
          get: {
            responses: {
              "200": {
                description: "ok",
                content: {
                  "application/json": {
                    schema: { $ref: "https://169.254.169.254/latest/meta-data" }
                  }
                }
              }
            }
          }
        }
      }
    });

    await expect(parseUntrustedOpenApiSpec(externalRefSpec)).rejects.toThrow(/External \$ref/);
    await expect(
      parseUntrustedOpenApiSpec(externalRefSpec, { maxBytes: 10 })
    ).rejects.toThrow(/maxBytes/);
  });

  it("diffs OpenAPI specs and runs idempotent fan-out for breaking changes", async () => {
    const specV1 = JSON.stringify({
      openapi: "3.0.3",
      info: { title: "Demo", version: "1.0.0" },
      paths: {
        "/v1/items": {
          get: {
            operationId: "GetItems",
            responses: {
              "200": {
                description: "ok",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      properties: { id: { type: "string" } }
                    }
                  }
                }
              }
            }
          }
        }
      }
    });

    const specV2 = JSON.stringify({
      openapi: "3.0.3",
      info: { title: "Demo", version: "2.0.0" },
      paths: {
        "/v1/items": {
          get: {
            operationId: "GetItems",
            deprecated: true,
            parameters: [{ name: "account", in: "query", required: true, schema: { type: "string" } }],
            responses: {
              "200": {
                description: "ok",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      properties: {}
                    }
                  }
                }
              }
            }
          }
        }
      }
    });

    const p1 = await parseUntrustedOpenApiSpec(specV1);
    const p2 = await parseUntrustedOpenApiSpec(specV2);
    const changes = diffOpenApiSpecs(p1.doc, p2.doc);
    expect(changes.some((c) => c.detail.reason === "required_parameter_added")).toBe(true);
    expect(changes.some((c) => c.detail.reason === "response_field_removed")).toBe(true);
    expect(changes.some((c) => c.detail.reason === "operation_deprecated")).toBe(true);

    const store = new InMemoryDiffSpecStore();
    store.addSnapshot(
      {
        id: "snap-1",
        vendorId: "v-1",
        versionLabel: "1.0.0",
        contentHash: "h1",
        storagePath: "demo/h1.json",
        fetchedAt: "2026-12-07T00:00:00Z"
      },
      specV1
    );
    store.addSnapshot(
      {
        id: "snap-2",
        vendorId: "v-1",
        versionLabel: "2.0.0",
        contentHash: "h2",
        storagePath: "demo/h2.json",
        fetchedAt: "2026-12-07T01:00:00Z"
      },
      specV2
    );
    store.addRepoLink({
      orgId: "org-1",
      repoId: "repo-1",
      vendorId: "v-1",
      enabled: true,
      installationActive: true
    });

    const firstRun = await processDiffSpecJob(store, {
      type: "diff_spec",
      vendorId: "v-1",
      fromSnapshotId: "snap-1",
      toSnapshotId: "snap-2"
    });
    expect(firstRun.newlyInserted).toBe(3);
    expect(firstRun.scansEnqueued).toBe(2);

    const retryRun = await processDiffSpecJob(store, {
      type: "diff_spec",
      vendorId: "v-1",
      fromSnapshotId: "snap-1",
      toSnapshotId: "snap-2"
    });
    expect(retryRun.newlyInserted).toBe(0);
    expect(retryRun.scansEnqueued).toBe(0);
  });
});
