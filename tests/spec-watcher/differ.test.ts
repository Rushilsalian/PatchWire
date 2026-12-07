import { readFileSync } from "node:fs";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { diffOpenApiSpecs, parseUntrustedOpenApiSpec } from "../../apps/worker/src/index.js";
import { BASE_MINIMAL_SPEC, NEXT_MINIMAL_SPEC } from "../fixtures/minimal-specs.js";

function loadCompressedStripeFixture(filename: string): string {
  const fullPath = path.resolve(process.cwd(), "tests", "fixtures", "stripe", filename);
  const gz = readFileSync(fullPath);
  return gunzipSync(gz).toString("utf8");
}

describe("Phase 2 Semantic OpenAPI Differ & Untrusted Parser", () => {
  it("classifies every required breaking, deprecation, and additive rule on hand-built minimal specs", async () => {
    const fromParsed = await parseUntrustedOpenApiSpec(JSON.stringify(BASE_MINIMAL_SPEC));
    const toParsed = await parseUntrustedOpenApiSpec(JSON.stringify(NEXT_MINIMAL_SPEC));

    const changes = diffOpenApiSpecs(fromParsed.doc, toParsed.doc);
    const reasons = new Set(changes.map((c) => `${c.kind}:${c.detail.reason}`));

    const expectedPairs = [
      "breaking:endpoint_removed",
      "breaking:operation_removed",
      "breaking:parameter_renamed",
      "breaking:required_parameter_added",
      "breaking:type_changed",
      "breaking:format_changed",
      "breaking:enum_value_removed",
      "breaking:response_field_removed",
      "breaking:required_request_field_added",
      "breaking:required_response_field_added",
      "deprecation:operation_deprecated",
      "deprecation:parameter_deprecated",
      "deprecation:schema_property_deprecated",
      "additive:endpoint_added",
      "additive:operation_added",
      "additive:optional_parameter_added",
      "additive:optional_request_field_added",
      "additive:optional_response_field_added",
      "additive:enum_value_added"
    ] as const;

    for (const pair of expectedPairs) {
      expect(reasons.has(pair), `Expected diff to include ${pair}`).toBe(true);
    }

    for (const change of changes) {
      expect(change.detail.source).toBe("openapi");
      expect(change.detail.summary.length).toBeGreaterThan(0);
    }
  });

  it("also detects direct parameter_removed without an added paired parameter", async () => {
    const v1 = {
      openapi: "3.0.3",
      info: { title: "ParamTest", version: "1" },
      paths: {
        "/v1/tokens": {
          get: {
            parameters: [{ name: "filter", in: "query", required: false, schema: { type: "string" } }],
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };
    const v2 = {
      openapi: "3.0.3",
      info: { title: "ParamTest", version: "2" },
      paths: {
        "/v1/tokens": {
          get: {
            parameters: [],
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };

    const p1 = await parseUntrustedOpenApiSpec(JSON.stringify(v1));
    const p2 = await parseUntrustedOpenApiSpec(JSON.stringify(v2));
    const changes = diffOpenApiSpecs(p1.doc, p2.doc);

    expect(changes).toHaveLength(1);
    expect(changes[0]?.kind).toBe("breaking");
    expect(changes[0]?.detail.reason).toBe("parameter_removed");
  });

  it("blocks external $ref SSRF, rejects oversized specs, strips __proto__, and terminates on circular $refs", async () => {
    await expect(
      parseUntrustedOpenApiSpec(
        JSON.stringify({
          openapi: "3.0.3",
          info: { title: "SSRF", version: "1" },
          paths: {
            "/x": {
              get: {
                responses: {
                  "200": {
                    description: "ok",
                    content: {
                      "application/json": {
                        schema: { $ref: "file:///etc/passwd" }
                      }
                    }
                  }
                }
              }
            }
          }
        })
      )
    ).rejects.toThrow(/External \$ref/);

    await expect(
      parseUntrustedOpenApiSpec(
        { openapi: "3.0.3", paths: { a: { b: { c: {} } } } },
        { maxDepth: 2 }
      )
    ).rejects.toThrow(/maximum nesting depth/);

    const withProto = '{"openapi":"3.0.3","info":{"title":"Proto","version":"1"},"__proto__":{"polluted":true},"paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}}}';
    const parsedProto = await parseUntrustedOpenApiSpec(withProto);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(parsedProto.version).toBe("3.0.3");

    const circularV1 = {
      openapi: "3.0.3",
      info: { title: "Circ", version: "1" },
      components: {
        schemas: {
          Node: {
            type: "object",
            properties: {
              id: { type: "string" },
              next: { $ref: "#/components/schemas/Node" }
            }
          }
        }
      },
      paths: {
        "/nodes": {
          get: {
            responses: {
              "200": {
                description: "ok",
                content: {
                  "application/json": {
                    schema: { $ref: "#/components/schemas/Node" }
                  }
                }
              }
            }
          }
        }
      }
    };
    const circularV2 = {
      ...circularV1,
      components: {
        schemas: {
          Node: {
            type: "object",
            properties: {
              id: { type: "string" },
              label: { type: "string" },
              next: { $ref: "#/components/schemas/Node" }
            }
          }
        }
      }
    };

    const c1 = await parseUntrustedOpenApiSpec(JSON.stringify(circularV1));
    const c2 = await parseUntrustedOpenApiSpec(JSON.stringify(circularV2));
    const circChanges = diffOpenApiSpecs(c1.doc, c2.doc);
    expect(circChanges.some((c) => c.detail.reason === "optional_response_field_added")).toBe(true);
  });

  it("parses and diffs 3 real historical Stripe OpenAPI spec releases (v2595 -> v2600 -> v2603)", async () => {
    const raw2595 = loadCompressedStripeFixture("v2595.openapi.spec3.json.gz");
    const raw2600 = loadCompressedStripeFixture("v2600.openapi.spec3.json.gz");
    const raw2603 = loadCompressedStripeFixture("v2603.openapi.spec3.json.gz");

    const [p2595, p2600, p2603] = await Promise.all([
      parseUntrustedOpenApiSpec(raw2595),
      parseUntrustedOpenApiSpec(raw2600),
      parseUntrustedOpenApiSpec(raw2603)
    ]);

    const diff1 = diffOpenApiSpecs(p2595.doc, p2600.doc);
    const diff2 = diffOpenApiSpecs(p2600.doc, p2603.doc);

    expect(diff1.length).toBeGreaterThan(0);
    expect(diff2.length).toBeGreaterThan(0);
    expect([...diff1, ...diff2].every((c) => c.detail.reason.length > 0)).toBe(true);
  }, 30_000);
});
