import { Pool } from "pg";

/**
 * Creates a Postgres connection pool configured for the `noesis_app` API role.
 */
export function createDbPool(connectionString: string): Pool {
  return new Pool({
    connectionString,
    max: 20,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000
  });
}
