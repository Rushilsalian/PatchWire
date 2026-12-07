import { createWorkspaceHealth, type WorkspaceHealth } from "@patchwire/shared";

export function getApiServiceHealth(): WorkspaceHealth {
  return createWorkspaceHealth("api");
}
