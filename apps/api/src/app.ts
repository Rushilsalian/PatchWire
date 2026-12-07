import express, { type Express, type NextFunction, type Request, type Response } from "express";
import { createWorkspaceHealth } from "@patchwire/shared";
import { createAuthMiddleware } from "./auth/middleware.js";
import type { OtpRateLimiter } from "./auth/otp.js";
import type { AuthStore } from "./auth/store.js";
import type { ApiConfig } from "./config.js";
import type { Mailer } from "./mail/mailer.js";
import { createAuthRouter } from "./routes/auth.js";
import { InMemoryVendorStore, type VendorStore, createVendorsRouter } from "./routes/vendors.js";

export interface AppDependencies {
  readonly config: ApiConfig;
  readonly authStore: AuthStore;
  readonly vendorStore?: VendorStore | undefined;
  readonly mailer: Mailer;
  readonly otpRateLimiter?: OtpRateLimiter | undefined;
  readonly verifyRateLimiter?: OtpRateLimiter | undefined;
  readonly now?: (() => Date) | undefined;
}

/**
 * Constructs the Express API application with injectable dependencies for tests and production.
 */
export function createApp(deps: AppDependencies): Express {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", deps.config.trustProxy ?? false);

  app.use((req: Request, res: Response, next: NextFunction): void => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");

    const origin = req.get("origin");
    if (origin === deps.config.webOrigin) {
      res.setHeader("Access-Control-Allow-Origin", deps.config.webOrigin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type,Authorization,X-CSRF-Token");
    }

    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }

    next();
  });

  app.use(express.json({ limit: "1mb" }));

  app.get("/health", (_req: Request, res: Response): void => {
    res.status(200).json(createWorkspaceHealth("api"));
  });

  const authMiddleware = createAuthMiddleware({
    publicKeyPem: deps.config.jwtPublicKey,
    authStore: deps.authStore,
    now: deps.now
  });

  app.use(
    "/auth",
    createAuthRouter({
      config: deps.config,
      authStore: deps.authStore,
      mailer: deps.mailer,
      authMiddleware,
      otpRateLimiter: deps.otpRateLimiter,
      verifyRateLimiter: deps.verifyRateLimiter,
      now: deps.now
    })
  );

  app.use(
    "/v1",
    createVendorsRouter({
      vendorStore: deps.vendorStore ?? new InMemoryVendorStore(),
      authMiddleware
    })
  );

  app.use((err: unknown, _req: Request, res: Response, next: NextFunction): void => {
    if (res.headersSent) {
      next(err);
      return;
    }
    res.status(500).json({ error: "Internal server error" });
  });

  return app;
}
