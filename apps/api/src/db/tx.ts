import type { OrgTxContext, SessionClaims } from "@patchwire/shared";

export interface QueryResultLike<Row = Record<string, unknown>> {
  readonly rows: readonly Row[];
  readonly rowCount?: number | null;
}

export interface PoolClientLike {
  query<Row = Record<string, unknown>>(
    text: string,
    values?: unknown[]
  ): Promise<QueryResultLike<Row>>;
  release(err?: boolean | Error): void;
}

export interface PoolLike {
  connect(): Promise<PoolClientLike>;
}

export interface RequestAuthState {
  readonly claims: SessionClaims;
  readonly context: OrgTxContext;
}

export interface RequestWithAuth {
  readonly auth?: RequestAuthState | undefined;
}

/**
 * Runs a callback inside an explicit Postgres transaction scoped to the caller's
 * `app.user_id` and `app.org_id` settings using transaction-local `set_config(..., true)`
 * so pooled connections never leak tenant state across requests.
 */
export async function withOrgTx<T>(
  pool: PoolLike,
  ctx: OrgTxContext,
  fn: (client: PoolClientLike) => Promise<T>
): Promise<T> {
  const client = await pool.connect();
  let released = false;

  try {
    await client.query("BEGIN");
    await client.query(
      "SELECT set_config('app.user_id', $1, true), set_config('app.org_id', $2, true)",
      [ctx.userId ?? "", ctx.orgId ?? ""]
    );
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    try {
      await client.query("ROLLBACK");
    } catch {
      released = true;
      client.release(true);
    }
    throw err;
  } finally {
    if (!released) {
      client.release();
    }
  }
}

/**
 * Runs a callback inside `withOrgTx` using the authenticated request's tenant context,
 * defaulting to `{ userId: null, orgId: null }` when unauthenticated.
 */
export async function withOrgTxFromRequest<T>(
  pool: PoolLike,
  req: RequestWithAuth,
  fn: (client: PoolClientLike) => Promise<T>
): Promise<T> {
  const ctx: OrgTxContext = req.auth?.context ?? { userId: null, orgId: null };
  return withOrgTx(pool, ctx, fn);
}
