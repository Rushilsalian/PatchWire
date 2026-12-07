import { createWorkspaceHealth, type WorkspaceHealth } from "@patchwire/shared";

export function getWebAppHealth(): WorkspaceHealth {
  return createWorkspaceHealth("web");
}
