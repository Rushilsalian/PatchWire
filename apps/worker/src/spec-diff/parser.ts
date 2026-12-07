import { dereference, type OpenAPIDocument } from "@readme/openapi-parser";

const DEFAULT_MAX_SPEC_BYTES = 32 * 1024 * 1024;
const DEFAULT_MAX_DEPTH = 128;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export interface ParseOpenApiOptions {
  readonly maxBytes?: number | undefined;
  readonly maxDepth?: number | undefined;
  readonly timeoutMs?: number | undefined;
}

export interface ParsedOpenApiDocument {
  readonly version: string;
  readonly doc: OpenAPIDocument;
  readonly rawVersionLabel: string | null;
}

function assertSafeJsonObject(
  value: unknown,
  depth: number,
  maxDepth: number,
  seen: WeakSet<object>
): unknown {
  if (depth > maxDepth) {
    throw new Error(`OpenAPI spec exceeded maximum nesting depth (${maxDepth})`);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    throw new Error("Circular JS object detected prior to OpenAPI dereferencing");
  }
  seen.add(value);

  try {
    if (Array.isArray(value)) {
      return value.map((item) => assertSafeJsonObject(item, depth + 1, maxDepth, seen));
    }

    const clean: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      if (FORBIDDEN_KEYS.has(key)) {
        continue;
      }
      const propVal = record[key];
      if (key === "$ref" && typeof propVal === "string") {
        const trimmed = propVal.trim();
        if (!trimmed.startsWith("#")) {
          throw new Error(`External $ref is forbidden in untrusted specs: ${trimmed}`);
        }
      }
      clean[key] = assertSafeJsonObject(propVal, depth + 1, maxDepth, seen);
    }
    return clean;
  } finally {
    seen.delete(value);
  }
}

function toPlainClone(
  value: unknown,
  depth = 0,
  maxDepth = DEFAULT_MAX_DEPTH,
  seen = new WeakSet<object>()
): unknown {
  if (depth > maxDepth) {
    throw new Error(`OpenAPI spec exceeded maximum nesting depth (${maxDepth})`);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return {};
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => toPlainClone(item, depth + 1, maxDepth, seen));
    }
    const obj: Record<string, unknown> = {};
    const rec = value as Record<string, unknown>;
    for (const key of Object.keys(rec)) {
      if (FORBIDDEN_KEYS.has(key)) {
        continue;
      }
      obj[key] = toPlainClone(rec[key], depth + 1, maxDepth, seen);
    }
    return obj;
  } finally {
    seen.delete(value);
  }
}

/**
 * Parses and dereferences an untrusted OpenAPI 3.x spec (JSON string or pre-parsed object).
 * Blocks external `$ref` targets (SSRF/local file reads), strips prototype-pollution keys,
 * enforces byte/depth/time limits, and handles circular schema graphs safely.
 */
export async function parseUntrustedOpenApiSpec(
  rawInput: string | Record<string, unknown>,
  options?: ParseOpenApiOptions
): Promise<ParsedOpenApiDocument> {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_SPEC_BYTES;
  const maxDepth = options?.maxDepth ?? DEFAULT_MAX_DEPTH;
  const timeoutMs = options?.timeoutMs ?? 25_000;

  let parsedRaw: unknown;
  if (typeof rawInput === "string") {
    const byteLength = Buffer.byteLength(rawInput, "utf8");
    if (byteLength > maxBytes) {
      throw new Error(`OpenAPI spec size (${byteLength} bytes) exceeds maxBytes (${maxBytes})`);
    }
    const trimmed = rawInput.trim();
    if (!trimmed.startsWith("{")) {
      throw new Error("Only JSON OpenAPI 3.x documents are supported by the worker parser");
    }
    parsedRaw = JSON.parse(trimmed) as unknown;
  } else {
    parsedRaw = toPlainClone(rawInput, 0, maxDepth);
  }

  if (parsedRaw === null || typeof parsedRaw !== "object" || Array.isArray(parsedRaw)) {
    throw new Error("OpenAPI specification must be a JSON object");
  }

  const sanitized = assertSafeJsonObject(parsedRaw, 0, maxDepth, new WeakSet()) as Record<
    string,
    unknown
  >;

  const openapiVersion = typeof sanitized.openapi === "string" ? sanitized.openapi : "";
  if (!/^3\./.test(openapiVersion)) {
    throw new Error(`Unsupported or missing OpenAPI 3.x version: "${openapiVersion}"`);
  }

  if (
    sanitized.paths === undefined ||
    sanitized.paths === null ||
    typeof sanitized.paths !== "object" ||
    Array.isArray(sanitized.paths)
  ) {
    throw new Error("OpenAPI specification must include a 'paths' object");
  }

  const infoObj =
    sanitized.info && typeof sanitized.info === "object"
      ? (sanitized.info as Record<string, unknown>)
      : null;
  const rawVersionLabel =
    infoObj && typeof infoObj.version === "string" ? infoObj.version : null;

  const plainForParser = toPlainClone(sanitized, 0, maxDepth) as OpenAPIDocument;
  const dereferenced = await dereference(plainForParser, {
    resolve: {
      external: false,
      file: false
    },
    dereference: {
      circular: true
    },
    timeoutMs
  });

  return {
    version: openapiVersion,
    doc: dereferenced,
    rawVersionLabel
  };
}
