export const BASE_MINIMAL_SPEC = {
  openapi: "3.0.3",
  info: { title: "Minimal Test API", version: "1.0.0" },
  paths: {
    "/v1/legacy": {
      get: {
        operationId: "GetLegacy",
        responses: { "200": { description: "ok" } }
      }
    },
    "/v1/charges": {
      get: {
        operationId: "ListCharges",
        parameters: [
          { name: "limit", in: "query", required: false, schema: { type: "integer" } },
          { name: "cursor", in: "query", required: false, schema: { type: "string" } }
        ],
        responses: {
          "200": {
            description: "ok",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["id"],
                  properties: {
                    id: { type: "string" },
                    legacy_flag: { type: "boolean" }
                  }
                }
              }
            }
          }
        }
      },
      post: {
        operationId: "CreateCharge",
        parameters: [
          { name: "idempotency_key", in: "header", required: false, schema: { type: "string" } }
        ],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["amount"],
                properties: {
                  amount: { type: "integer", format: "int64" },
                  currency: { type: "string", enum: ["usd", "eur", "gbp"] },
                  capture_method: { type: "string" }
                }
              }
            }
          }
        },
        responses: {
          "200": {
            description: "created",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["id"],
                  properties: {
                    id: { type: "string", format: "uuid" },
                    status: { type: "string", enum: ["succeeded", "pending"] },
                    receipt_url: { type: "string" }
                  }
                }
              }
            }
          }
        }
      },
      delete: {
        operationId: "DeleteCharge",
        responses: { "200": { description: "deleted" } }
      }
    }
  }
} as const;

export const NEXT_MINIMAL_SPEC = {
  openapi: "3.0.3",
  info: { title: "Minimal Test API", version: "2.0.0" },
  paths: {
    // /v1/legacy removed -> endpoint_removed (breaking)
    "/v1/charges": {
      get: {
        operationId: "ListCharges",
        deprecated: true, // operation_deprecated (deprecation)
        parameters: [
          // limit removed + page added required in query -> parameter_renamed (breaking)
          { name: "page", in: "query", required: true, schema: { type: "integer" } },
          // cursor deprecated -> parameter_deprecated (deprecation)
          { name: "cursor", in: "query", required: false, deprecated: true, schema: { type: "string" } },
          // optional parameter added -> optional_parameter_added (additive)
          { name: "expand", in: "query", required: false, schema: { type: "string" } }
        ],
        responses: {
          "200": {
            description: "ok",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  // legacy_flag removed -> response_field_removed (breaking)
                  // id remains; note added optional response field + newly required response field
                  required: ["id", "object"],
                  properties: {
                    id: { type: "string" },
                    object: { type: "string" }, // required_response_field_added (breaking)
                    livemode: { type: "boolean" } // optional_response_field_added (additive)
                  }
                }
              }
            }
          }
        }
      },
      post: {
        operationId: "CreateCharge",
        parameters: [
          // optional -> required -> required_parameter_added (breaking)
          { name: "idempotency_key", in: "header", required: true, schema: { type: "string" } },
          // brand new required query parameter -> required_parameter_added (breaking)
          { name: "api_version", in: "query", required: true, schema: { type: "string" } }
        ],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["amount", "customer"],
                properties: {
                  // type changed integer -> string -> type_changed (breaking)
                  amount: { type: "string", format: "decimal" },
                  // enum gbp removed, jpy added -> enum_value_removed (breaking) + enum_value_added (additive)
                  currency: { type: "string", enum: ["usd", "eur", "jpy"] },
                  // schema property deprecated -> schema_property_deprecated (deprecation)
                  capture_method: { type: "string", deprecated: true },
                  // new required request field -> required_request_field_added (breaking)
                  customer: { type: "string" },
                  // new optional request field -> optional_request_field_added (additive)
                  description: { type: "string" }
                }
              }
            }
          }
        },
        responses: {
          "200": {
            description: "created",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["id"],
                  properties: {
                    // format changed uuid -> ulid -> format_changed (breaking)
                    id: { type: "string", format: "ulid" },
                    status: { type: "string", enum: ["succeeded", "pending"] },
                    receipt_url: { type: "string" }
                  }
                }
              }
            }
          }
        }
      },
      // delete removed -> operation_removed (breaking)
      patch: {
        // patch added -> operation_added (additive)
        operationId: "UpdateCharge",
        responses: { "200": { description: "updated" } }
      }
    },
    "/v1/refunds": {
      // new endpoint -> endpoint_added (additive)
      post: {
        operationId: "CreateRefund",
        responses: { "200": { description: "ok" } }
      }
    }
  }
} as const;
