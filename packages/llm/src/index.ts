import { createWorkspaceHealth, type WorkspaceHealth } from "@patchwire/shared";

export function getLlmModuleHealth(): WorkspaceHealth {
  return createWorkspaceHealth("llm");
}
