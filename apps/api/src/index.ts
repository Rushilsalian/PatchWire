import { pathToFileURL } from "node:url";
import { createWorkspaceHealth, type WorkspaceHealth } from "@patchwire/shared";
import { createApp, type AppDependencies } from "./app.js";
import { PgAuthStore } from "./auth/pg-store.js";
import { loadConfig } from "./config.js";
import { createDbPool } from "./db/pool.js";
import { createNodemailerSender } from "./mail/mailer.js";

export function getApiServiceHealth(): WorkspaceHealth {
  return createWorkspaceHealth("api");
}

export { createApp, type AppDependencies };
export { loadConfig, type ApiConfig, type SmtpConfig } from "./config.js";
export { createDbPool } from "./db/pool.js";
export {
  withOrgTx,
  withOrgTxFromRequest,
  type PoolClientLike,
  type PoolLike,
  type QueryResultLike,
  type RequestAuthState,
  type RequestWithAuth
} from "./db/tx.js";
export {
  createAuthMiddleware,
  type AuthContext,
  type AuthenticatedRequest,
  type AuthMiddleware,
  type AuthMiddlewareDeps
} from "./auth/middleware.js";
export { PgAuthStore } from "./auth/pg-store.js";
export { InMemoryAuthStore, type AuthStore } from "./auth/store.js";
export { createNodemailerSender, type Mailer, type SendMailInput } from "./mail/mailer.js";

export function startApiServer(): void {
  const config = loadConfig();
  const pool = createDbPool(config.databaseUrl);
  const authStore = new PgAuthStore(pool);
  const mailer = createNodemailerSender(config.smtp);
  const app = createApp({ config, authStore, mailer });

  const server = app.listen(config.apiPort, () => {
    process.stdout.write(`Patchwire API listening on port ${config.apiPort}\n`);
  });

  const shutdown = (): void => {
    server.close(() => {
      void pool.end();
    });
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

const isMainModule =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainModule) {
  startApiServer();
}
