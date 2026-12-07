import type { OpenAPIDocument } from "@readme/openapi-parser";
import type { ChangeKind, ChangeReasonCode, SpecChangeDetail } from "@patchwire/shared";

export interface ClassifiedSpecChange {
  readonly kind: ChangeKind;
  readonly method: string | null;
  readonly path: string | null;
  readonly operationId: string | null;
  readonly detail: SpecChangeDetail;
}

const HTTP_METHODS = [
  "get",
  "put",
  "post",
  "delete",
  "options",
  "head",
  "patch",
  "trace"
] as const;

const MAX_SCHEMA_DEPTH = 6;
const MAX_SCHEMA_COMPARISONS_PER_OP = 5000;

type AnyRecord = Record<string, unknown>;

function isRecord(value: unknown): value is AnyRecord {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asArray(value: unknown): readonly unknown[] {
  return Array.isArray(value) ? value : [];
}

function getString(record: AnyRecord | undefined, key: string): string | null {
  if (!record) return null;
  const val = record[key];
  return typeof val === "string" ? val : null;
}

function getBool(record: AnyRecord | undefined, key: string): boolean {
  if (!record) return false;
  return record[key] === true;
}

function mergeParameters(
  pathParams: readonly unknown[],
  opParams: readonly unknown[]
): ReadonlyMap<string, AnyRecord> {
  const map = new Map<string, AnyRecord>();
  for (const item of [...pathParams, ...opParams]) {
    if (!isRecord(item)) continue;
    const name = getString(item, "name");
    const loc = getString(item, "in");
    if (!name || !loc) continue;
    map.set(`${loc}:${name}`, item);
  }
  return map;
}

function normalizeType(schema: AnyRecord | undefined): string | null {
  if (!schema) return null;
  const t = schema.type;
  if (typeof t === "string") {
    return getBool(schema, "nullable") ? `${t}|null` : t;
  }
  if (Array.isArray(t)) {
    return [...t].map(String).sort().join("|");
  }
  if (Array.isArray(schema.oneOf)) return "oneOf";
  if (Array.isArray(schema.anyOf)) return "anyOf";
  if (Array.isArray(schema.allOf)) return "allOf";
  return null;
}

function extractEffectiveProperties(schema: AnyRecord | undefined): {
  readonly properties: ReadonlyMap<string, AnyRecord>;
  readonly required: ReadonlySet<string>;
} {
  const properties = new Map<string, AnyRecord>();
  const required = new Set<string>();
  if (!schema) {
    return { properties, required };
  }

  const visit = (node: AnyRecord, depth: number): void => {
    if (depth > 4) return;
    if (isRecord(node.properties)) {
      for (const [propName, propSchema] of Object.entries(node.properties)) {
        if (isRecord(propSchema)) {
          properties.set(propName, propSchema);
        }
      }
    }
    for (const req of asArray(node.required)) {
      if (typeof req === "string") {
        required.add(req);
      }
    }
    for (const sub of asArray(node.allOf)) {
      if (isRecord(sub)) {
        visit(sub, depth + 1);
      }
    }
  };

  visit(schema, 0);
  return { properties, required };
}

function extractEnumValues(schema: AnyRecord | undefined): readonly string[] | null {
  if (!schema || !Array.isArray(schema.enum)) {
    return null;
  }
  return schema.enum.map((v) => JSON.stringify(v));
}

function makeChange(input: {
  readonly kind: ChangeKind;
  readonly method: string | null;
  readonly path: string | null;
  readonly operationId: string | null;
  readonly reason: ChangeReasonCode;
  readonly summary: string;
  readonly location?: string | undefined;
  readonly before?: unknown;
  readonly after?: unknown;
}): ClassifiedSpecChange {
  return {
    kind: input.kind,
    method: input.method,
    path: input.path,
    operationId: input.operationId,
    detail: {
      source: "openapi",
      reason: input.reason,
      summary: input.summary,
      ...(input.location !== undefined ? { location: input.location } : {}),
      ...(input.before !== undefined ? { before: input.before } : {}),
      ...(input.after !== undefined ? { after: input.after } : {})
    }
  };
}

function pickJsonSchemaFromMedia(container: unknown): AnyRecord | null {
  if (!isRecord(container) || !isRecord(container.content)) {
    return null;
  }
  const content = container.content;
  const preferred =
    content["application/json"] ??
    content["application/x-www-form-urlencoded"] ??
    Object.values(content)[0];
  if (!isRecord(preferred) || !isRecord(preferred.schema)) {
    return null;
  }
  return preferred.schema;
}

function pickSuccessResponse(responses: unknown): AnyRecord | null {
  if (!isRecord(responses)) return null;
  for (const code of ["200", "201", "202", "204", "default"]) {
    const resp = responses[code];
    if (isRecord(resp)) {
      return resp;
    }
  }
  return null;
}

interface CompareSchemaContext {
  readonly method: string;
  readonly path: string;
  readonly operationId: string | null;
  readonly direction: "request" | "response";
  readonly out: ClassifiedSpecChange[];
  readonly activePairs: WeakMap<object, WeakSet<object>>;
  readonly budget: { comparisons: number };
}

function hasActivePair(
  map: WeakMap<object, WeakSet<object>>,
  a: object,
  b: object
): boolean {
  return map.get(a)?.has(b) ?? false;
}

function addActivePair(
  map: WeakMap<object, WeakSet<object>>,
  a: object,
  b: object
): void {
  let set = map.get(a);
  if (!set) {
    set = new WeakSet<object>();
    map.set(a, set);
  }
  set.add(b);
}

function removeActivePair(
  map: WeakMap<object, WeakSet<object>>,
  a: object,
  b: object
): void {
  map.get(a)?.delete(b);
}

function compareSchemas(
  fromSchema: AnyRecord,
  toSchema: AnyRecord,
  location: string,
  depth: number,
  ctx: CompareSchemaContext
): void {
  if (depth > MAX_SCHEMA_DEPTH) {
    return;
  }
  if (ctx.budget.comparisons >= MAX_SCHEMA_COMPARISONS_PER_OP) {
    return;
  }
  ctx.budget.comparisons += 1;
  if (hasActivePair(ctx.activePairs, fromSchema, toSchema)) {
    return;
  }
  addActivePair(ctx.activePairs, fromSchema, toSchema);

  try {
    const fromType = normalizeType(fromSchema);
    const toType = normalizeType(toSchema);
    if (fromType && toType && fromType !== toType) {
      ctx.out.push(
        makeChange({
          kind: "breaking",
          method: ctx.method,
          path: ctx.path,
          operationId: ctx.operationId,
          reason: "type_changed",
          summary: `Schema type changed at ${location}: ${fromType} -> ${toType}`,
          location,
          before: fromType,
          after: toType
        })
      );
      return;
    }

    const fromFormat = getString(fromSchema, "format");
    const toFormat = getString(toSchema, "format");
    if (fromFormat !== toFormat && (fromFormat !== null || toFormat !== null)) {
      ctx.out.push(
        makeChange({
          kind: "breaking",
          method: ctx.method,
          path: ctx.path,
          operationId: ctx.operationId,
          reason: "format_changed",
          summary: `Schema format changed at ${location}: ${fromFormat ?? "none"} -> ${toFormat ?? "none"}`,
          location,
          before: fromFormat,
          after: toFormat
        })
      );
    }

    const fromEnum = extractEnumValues(fromSchema);
    const toEnum = extractEnumValues(toSchema);
    if (fromEnum && toEnum) {
      const toSet = new Set(toEnum);
      const fromSet = new Set(fromEnum);
      for (const val of fromEnum) {
        if (!toSet.has(val)) {
          ctx.out.push(
            makeChange({
              kind: "breaking",
              method: ctx.method,
              path: ctx.path,
              operationId: ctx.operationId,
              reason: "enum_value_removed",
              summary: `Enum value ${val} removed at ${location}`,
              location,
              before: val
            })
          );
        }
      }
      for (const val of toEnum) {
        if (!fromSet.has(val)) {
          ctx.out.push(
            makeChange({
              kind: "additive",
              method: ctx.method,
              path: ctx.path,
              operationId: ctx.operationId,
              reason: "enum_value_added",
              summary: `Enum value ${val} added at ${location}`,
              location,
              after: val
            })
          );
        }
      }
    }

    if (!getBool(fromSchema, "deprecated") && getBool(toSchema, "deprecated") && depth > 0) {
      ctx.out.push(
        makeChange({
          kind: "deprecation",
          method: ctx.method,
          path: ctx.path,
          operationId: ctx.operationId,
          reason: "schema_property_deprecated",
          summary: `Property deprecated at ${location}`,
          location,
          before: false,
          after: true
        })
      );
    }

    if (fromType === "array" && isRecord(fromSchema.items) && isRecord(toSchema.items)) {
      compareSchemas(fromSchema.items, toSchema.items, `${location}[]`, depth + 1, ctx);
    }

    const fromProps = extractEffectiveProperties(fromSchema);
    const toProps = extractEffectiveProperties(toSchema);

    for (const [propName, fromPropSchema] of fromProps.properties) {
      const propLoc = `${location}.${propName}`;
      const toPropSchema = toProps.properties.get(propName);
      if (!toPropSchema) {
        if (ctx.direction === "response") {
          ctx.out.push(
            makeChange({
              kind: "breaking",
              method: ctx.method,
              path: ctx.path,
              operationId: ctx.operationId,
              reason: "response_field_removed",
              summary: `Response field '${propName}' removed at ${propLoc}`,
              location: propLoc,
              before: propName
            })
          );
        }
        continue;
      }

      const wasRequired = fromProps.required.has(propName);
      const isRequired = toProps.required.has(propName);
      if (!wasRequired && isRequired) {
        ctx.out.push(
          makeChange({
            kind: "breaking",
            method: ctx.method,
            path: ctx.path,
            operationId: ctx.operationId,
            reason:
              ctx.direction === "request"
                ? "required_request_field_added"
                : "required_response_field_added",
            summary: `${
              ctx.direction === "request" ? "Request" : "Response"
            } field '${propName}' became required at ${propLoc}`,
            location: propLoc,
            before: { required: false },
            after: { required: true }
          })
        );
      }

      compareSchemas(fromPropSchema, toPropSchema, propLoc, depth + 1, ctx);
    }

    for (const propName of toProps.properties.keys()) {
      if (fromProps.properties.has(propName)) {
        continue;
      }
      const propLoc = `${location}.${propName}`;
      const isRequired = toProps.required.has(propName);
      if (isRequired) {
        ctx.out.push(
          makeChange({
            kind: "breaking",
            method: ctx.method,
            path: ctx.path,
            operationId: ctx.operationId,
            reason:
              ctx.direction === "request"
                ? "required_request_field_added"
                : "required_response_field_added",
            summary: `New required ${ctx.direction} field '${propName}' added at ${propLoc}`,
            location: propLoc,
            after: { required: true }
          })
        );
      } else {
        ctx.out.push(
          makeChange({
            kind: "additive",
            method: ctx.method,
            path: ctx.path,
            operationId: ctx.operationId,
            reason:
              ctx.direction === "request"
                ? "optional_request_field_added"
                : "optional_response_field_added",
            summary: `Optional ${ctx.direction} field '${propName}' added at ${propLoc}`,
            location: propLoc,
            after: { required: false }
          })
        );
      }
    }
  } finally {
    removeActivePair(ctx.activePairs, fromSchema, toSchema);
  }
}

/**
 * Computes a semantic diff between two dereferenced OpenAPI 3.x documents,
 * classifying each change into `breaking`, `deprecation`, or `additive` with a
 * machine-readable `detail.reason` for auditability and downstream AST matching.
 */
export function diffOpenApiSpecs(
  fromDoc: OpenAPIDocument,
  toDoc: OpenAPIDocument
): readonly ClassifiedSpecChange[] {
  const changes: ClassifiedSpecChange[] = [];
  const fromPaths = isRecord(fromDoc.paths) ? fromDoc.paths : {};
  const toPaths = isRecord(toDoc.paths) ? toDoc.paths : {};

  for (const [pathKey, fromPathItem] of Object.entries(fromPaths)) {
    if (!isRecord(fromPathItem)) continue;
    const toPathItem = toPaths[pathKey];

    if (!isRecord(toPathItem)) {
      changes.push(
        makeChange({
          kind: "breaking",
          method: null,
          path: pathKey,
          operationId: null,
          reason: "endpoint_removed",
          summary: `Endpoint '${pathKey}' was removed`,
          location: `paths.${pathKey}`,
          before: pathKey
        })
      );
      continue;
    }

    const fromPathParams = asArray(fromPathItem.parameters);
    const toPathParams = asArray(toPathItem.parameters);

    for (const methodKey of HTTP_METHODS) {
      const upperMethod = methodKey.toUpperCase();
      const fromOp = fromPathItem[methodKey];
      const toOp = toPathItem[methodKey];

      if (isRecord(fromOp) && !isRecord(toOp)) {
        changes.push(
          makeChange({
            kind: "breaking",
            method: upperMethod,
            path: pathKey,
            operationId: getString(fromOp, "operationId"),
            reason: "operation_removed",
            summary: `Operation ${upperMethod} ${pathKey} was removed`,
            location: `paths.${pathKey}.${methodKey}`
          })
        );
        continue;
      }

      if (!isRecord(fromOp) && isRecord(toOp)) {
        changes.push(
          makeChange({
            kind: "additive",
            method: upperMethod,
            path: pathKey,
            operationId: getString(toOp, "operationId"),
            reason: "operation_added",
            summary: `Operation ${upperMethod} ${pathKey} was added`,
            location: `paths.${pathKey}.${methodKey}`
          })
        );
        continue;
      }

      if (!isRecord(fromOp) || !isRecord(toOp)) {
        continue;
      }

      const operationId =
        getString(toOp, "operationId") ?? getString(fromOp, "operationId");

      // Operation deprecation transition
      if (!getBool(fromOp, "deprecated") && getBool(toOp, "deprecated")) {
        changes.push(
          makeChange({
            kind: "deprecation",
            method: upperMethod,
            path: pathKey,
            operationId,
            reason: "operation_deprecated",
            summary: `Operation ${upperMethod} ${pathKey} was marked deprecated`,
            location: `paths.${pathKey}.${methodKey}.deprecated`,
            before: false,
            after: true
          })
        );
      }

      // Parameters diff (merged path-level + operation-level)
      const fromMergedParams = mergeParameters(fromPathParams, asArray(fromOp.parameters));
      const toMergedParams = mergeParameters(toPathParams, asArray(toOp.parameters));

      const removedParams: Array<{ key: string; param: AnyRecord }> = [];
      const addedRequiredParams: Array<{ key: string; param: AnyRecord }> = [];

      for (const [paramKey, fromParam] of fromMergedParams) {
        const toParam = toMergedParams.get(paramKey);
        const paramName = getString(fromParam, "name") ?? paramKey;
        const paramIn = getString(fromParam, "in") ?? "query";
        const loc = `parameters.${paramIn}.${paramName}`;

        if (!toParam) {
          removedParams.push({ key: paramKey, param: fromParam });
          continue;
        }

        if (!getBool(fromParam, "deprecated") && getBool(toParam, "deprecated")) {
          changes.push(
            makeChange({
              kind: "deprecation",
              method: upperMethod,
              path: pathKey,
              operationId,
              reason: "parameter_deprecated",
              summary: `Parameter '${paramName}' (${paramIn}) marked deprecated on ${upperMethod} ${pathKey}`,
              location: loc,
              before: false,
              after: true
            })
          );
        }

        const wasRequired = getBool(fromParam, "required");
        const isRequired = getBool(toParam, "required");
        if (!wasRequired && isRequired) {
          changes.push(
            makeChange({
              kind: "breaking",
              method: upperMethod,
              path: pathKey,
              operationId,
              reason: "required_parameter_added",
              summary: `Parameter '${paramName}' (${paramIn}) became required on ${upperMethod} ${pathKey}`,
              location: loc,
              before: { required: false },
              after: { required: true }
            })
          );
        }

        if (isRecord(fromParam.schema) && isRecord(toParam.schema)) {
          compareSchemas(fromParam.schema, toParam.schema, loc, 0, {
            method: upperMethod,
            path: pathKey,
            operationId,
            direction: "request",
            out: changes,
            activePairs: new WeakMap(),
            budget: { comparisons: 0 }
          });
        }
      }

      for (const [paramKey, toParam] of toMergedParams) {
        if (fromMergedParams.has(paramKey)) {
          continue;
        }
        const paramName = getString(toParam, "name") ?? paramKey;
        const paramIn = getString(toParam, "in") ?? "query";
        const loc = `parameters.${paramIn}.${paramName}`;
        const isRequired = getBool(toParam, "required");
        if (isRequired) {
          addedRequiredParams.push({ key: paramKey, param: toParam });
        } else {
          changes.push(
            makeChange({
              kind: "additive",
              method: upperMethod,
              path: pathKey,
              operationId,
              reason: "optional_parameter_added",
              summary: `Optional parameter '${paramName}' (${paramIn}) added on ${upperMethod} ${pathKey}`,
              location: loc,
              after: { name: paramName, in: paramIn, required: false }
            })
          );
        }
      }

      // Detect parameter renames when a single removed parameter pairs with a new required parameter in the same `in` location
      const matchedAddedIndices = new Set<number>();
      for (const removed of removedParams) {
        const oldName = getString(removed.param, "name") ?? removed.key;
        const oldIn = getString(removed.param, "in") ?? "query";
        const pairIdx = addedRequiredParams.findIndex(
          (added, idx) =>
            !matchedAddedIndices.has(idx) && getString(added.param, "in") === oldIn
        );
        if (pairIdx !== -1) {
          matchedAddedIndices.add(pairIdx);
          const addedEntry = addedRequiredParams[pairIdx];
          const newName = getString(addedEntry?.param, "name") ?? "";
          changes.push(
            makeChange({
              kind: "breaking",
              method: upperMethod,
              path: pathKey,
              operationId,
              reason: "parameter_renamed",
              summary: `Parameter '${oldName}' (${oldIn}) replaced/renamed to '${newName}' on ${upperMethod} ${pathKey}`,
              location: `parameters.${oldIn}.${oldName}`,
              before: oldName,
              after: newName
            })
          );
        } else {
          changes.push(
            makeChange({
              kind: "breaking",
              method: upperMethod,
              path: pathKey,
              operationId,
              reason: "parameter_removed",
              summary: `Parameter '${oldName}' (${oldIn}) removed from ${upperMethod} ${pathKey}`,
              location: `parameters.${oldIn}.${oldName}`,
              before: oldName
            })
          );
        }
      }

      for (let i = 0; i < addedRequiredParams.length; i += 1) {
        if (matchedAddedIndices.has(i)) continue;
        const added = addedRequiredParams[i];
        if (!added) continue;
        const paramName = getString(added.param, "name") ?? added.key;
        const paramIn = getString(added.param, "in") ?? "query";
        changes.push(
          makeChange({
            kind: "breaking",
            method: upperMethod,
            path: pathKey,
            operationId,
            reason: "required_parameter_added",
            summary: `Required parameter '${paramName}' (${paramIn}) added to ${upperMethod} ${pathKey}`,
            location: `parameters.${paramIn}.${paramName}`,
            after: { name: paramName, in: paramIn, required: true }
          })
        );
      }

      // Request body diff
      const fromReqSchema = pickJsonSchemaFromMedia(fromOp.requestBody);
      const toReqSchema = pickJsonSchemaFromMedia(toOp.requestBody);
      if (fromReqSchema && toReqSchema) {
        compareSchemas(fromReqSchema, toReqSchema, "requestBody", 0, {
          method: upperMethod,
          path: pathKey,
          operationId,
          direction: "request",
          out: changes,
          activePairs: new WeakMap(),
          budget: { comparisons: 0 }
        });
      }

      // Primary response schema diff
      const fromResp = pickSuccessResponse(fromOp.responses);
      const toResp = pickSuccessResponse(toOp.responses);
      const fromRespSchema = pickJsonSchemaFromMedia(fromResp);
      const toRespSchema = pickJsonSchemaFromMedia(toResp);
      if (fromRespSchema && toRespSchema) {
        compareSchemas(fromRespSchema, toRespSchema, "responseBody", 0, {
          method: upperMethod,
          path: pathKey,
          operationId,
          direction: "response",
          out: changes,
          activePairs: new WeakMap(),
          budget: { comparisons: 0 }
        });
      }
    }
  }

  for (const [pathKey, toPathItem] of Object.entries(toPaths)) {
    if (pathKey in fromPaths || !isRecord(toPathItem)) {
      continue;
    }
    changes.push(
      makeChange({
        kind: "additive",
        method: null,
        path: pathKey,
        operationId: null,
        reason: "endpoint_added",
        summary: `New endpoint '${pathKey}' was added`,
        location: `paths.${pathKey}`,
        after: pathKey
      })
    );
  }

  return changes;
}
