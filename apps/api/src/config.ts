import { z } from "zod";

function normalizePem(value: string): string {
  return value.replace(/\\n/g, "\n").trim();
}

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  WEB_ORIGIN: z.string().url(),
  DATABASE_URL: z.string().min(1),
  OTP_PEPPER: z.string().min(16),
  JWT_PRIVATE_KEY: z.string().min(1).transform(normalizePem),
  JWT_PUBLIC_KEY: z.string().min(1).transform(normalizePem),
  SMTP_HOST: z.string().min(1),
  SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(587),
  SMTP_USER: z.string().min(1),
  SMTP_PASS: z.string().min(1),
  SMTP_FROM: z.string().min(1)
});

export interface SmtpConfig {
  readonly host: string;
  readonly port: number;
  readonly user: string;
  readonly pass: string;
  readonly from: string;
}

export interface ApiConfig {
  readonly nodeEnv: "development" | "test" | "production";
  readonly apiPort: number;
  readonly webOrigin: string;
  readonly databaseUrl: string;
  readonly otpPepper: string;
  readonly jwtPrivateKey: string;
  readonly jwtPublicKey: string;
  readonly smtp: SmtpConfig;
}

/**
 * Parses and validates API runtime configuration from environment variables.
 * Validation errors omit secret values to avoid credential leakage.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): ApiConfig {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `${issue.path.join(".") || "env"}: ${issue.message}`)
      .join("; ");
    throw new Error(`Invalid API configuration: ${details}`);
  }

  const data = parsed.data;
  return {
    nodeEnv: data.NODE_ENV,
    apiPort: data.API_PORT,
    webOrigin: data.WEB_ORIGIN,
    databaseUrl: data.DATABASE_URL,
    otpPepper: data.OTP_PEPPER,
    jwtPrivateKey: data.JWT_PRIVATE_KEY,
    jwtPublicKey: data.JWT_PUBLIC_KEY,
    smtp: {
      host: data.SMTP_HOST,
      port: data.SMTP_PORT,
      user: data.SMTP_USER,
      pass: data.SMTP_PASS,
      from: data.SMTP_FROM
    }
  };
}
