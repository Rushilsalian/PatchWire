import { getLlmModuleHealth } from "@patchwire/llm";
import { createWorkspaceHealth, type WorkspaceHealth } from "@patchwire/shared";

export function getWorkerServiceHealth(): {
  readonly worker: WorkspaceHealth;
  readonly llm: WorkspaceHealth;
} {
  return {
    worker: createWorkspaceHealth("worker"),
    llm: getLlmModuleHealth()
  };
}

export {
  parseUntrustedOpenApiSpec,
  type ParseOpenApiOptions,
  type ParsedOpenApiDocument
} from "./spec-diff/parser.js";
export { diffOpenApiSpecs, type ClassifiedSpecChange } from "./spec-diff/differ.js";
export {
  InMemoryDiffSpecStore,
  PgDiffSpecStore,
  processDiffSpecJob,
  type DiffSpecJobOutcome,
  type DiffSpecStore,
  type InMemoryRepoLink,
  type LoadedSnapshot,
  type PersistedChangeResult,
  type SnapshotLoaderFn
} from "./jobs/diff-spec.js";
