export const PATCHWIRE_APP_NAME = "patchwire" as const;

export interface WorkspaceHealth {
  readonly app: typeof PATCHWIRE_APP_NAME;
  readonly service: string;
  readonly ok: boolean;
}

export function createWorkspaceHealth(service: string): WorkspaceHealth {
  return {
    app: PATCHWIRE_APP_NAME,
    service,
    ok: true
  };
}

export * from "./types/domain.js";
export * from "./types/auth.js";
export * from "./types/spec.js";
