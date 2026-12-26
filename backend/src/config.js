import crypto from "node:crypto";
import dotenv from "dotenv";

dotenv.config();

const env = process.env;

const int = (value, fallback) => {
  const parsed = Number.parseInt(value ?? "", 10);
  return Number.isFinite(parsed) ? parsed : fallback;
};

const list = (value) =>
  (value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);

// protects second factors and lets known browsers be recognized. one that changes with every restart is fine for
// trying things out, but not for a second factor
let authSecret = env.AUTH_SECRET ?? "";
const secretIsTemporary = authSecret.length < 32;
if (secretIsTemporary) {
  if (env.NODE_ENV === "production") {
    throw new Error("AUTH_SECRET must be at least 32 characters in production");
  }
  authSecret = crypto.randomBytes(48).toString("hex");
  console.warn("[config] AUTH_SECRET missing or short, using a random one for this process");
}

const config = {
  port: int(env.PORT, 3001),
  host: env.HOST || "127.0.0.1",
  corsOrigins: list(env.CORS_ORIGINS || "http://localhost:5173,http://127.0.0.1:5173"),
  // whose word is taken for the address of a visitor, such as the nginx in front of the api. nobody's by default
  trustProxy: list(env.TRUST_PROXY),
  // where people open the console, for the links in notifications
  consoleUrl: (env.CONSOLE_URL || list(env.CORS_ORIGINS)[0] || "http://localhost:5173").replace(/\/+$/, ""),
  // addresses inside the network that notifications may be sent to. none by default, see lib/outside.js
  webhookAllow: list(env.AEGORIA_WEBHOOK_ALLOW),
  db: {
    host: env.DB_HOST || "localhost",
    port: int(env.DB_PORT, 5432),
    user: env.DB_USER || "postgres",
    password: env.DB_PASSWORD || "postgres",
    database: env.DB_NAME || "monitoring_db"
  },
  auth: {
    username: env.ADMIN_USERNAME || "admin",
    password: env.ADMIN_PASSWORD || "",
    displayName: env.ADMIN_DISPLAY_NAME || "security lead",
    secret: authSecret,
    secretIsTemporary,
    ttlSeconds: int(env.AUTH_TTL_HOURS, 8) * 3600
  },
  ingestToken: env.AEGORIA_INGEST_TOKEN || "",
  // what the engine and the ai service ask for, when they were started with one
  serviceToken: (env.AEGORIA_SERVICE_TOKEN || "").trim(),
  // only for signed ingest requests. a full report holds up to 20,000 events
  bodyLimit: env.BODY_LIMIT || "32mb",
  services: {
    engine: (env.AEGORIA_RUST_URL || "http://localhost:3000").replace(/\/+$/, ""),
    ai: (env.AEGORIA_AI_URL || "http://localhost:5001").replace(/\/+$/, "")
  }
};

if (config.auth.password.length < 8) {
  console.warn("[config] ADMIN_PASSWORD is unset or under 8 characters, sign in is disabled");
}
if (config.ingestToken.length < 16) {
  console.warn("[config] AEGORIA_INGEST_TOKEN is unset or under 16 characters, report ingest is disabled");
}

export default config;
