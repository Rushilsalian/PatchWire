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
