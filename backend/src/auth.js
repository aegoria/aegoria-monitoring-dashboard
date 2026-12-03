import crypto from "node:crypto";

import config from "./config.js";
import { HttpError } from "./lib/http.js";

// minimal hs256 jwt, enough for a single operator account without another dependency

const b64url = (input) => Buffer.from(input).toString("base64url");
const HEADER = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));

const sign = (data) => crypto.createHmac("sha256", config.auth.secret).update(data).digest("base64url");

// compares fixed length digests so neither content nor length leaks through timing
const safeEqual = (a, b) => {
  const left = crypto.createHash("sha256").update(String(a)).digest();
  const right = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(left, right);
};

export const issueToken = (username) => {
  const now = Math.floor(Date.now() / 1000);
  const payload = b64url(JSON.stringify({ sub: username, iat: now, exp: now + config.auth.ttlSeconds }));
  const body = `${HEADER}.${payload}`;
  return { token: `${body}.${sign(body)}`, expiresAt: new Date((now + config.auth.ttlSeconds) * 1000) };
};

export const verifyToken = (token) => {
  const parts = String(token).split(".");
  if (parts.length !== 3 || parts[0] !== HEADER) return null;
  const [header, payload, signature] = parts;
  if (!safeEqual(signature, sign(`${header}.${payload}`))) return null;
  try {
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (typeof claims.exp !== "number" || claims.exp * 1000 <= Date.now()) return null;
    if (claims.sub !== config.auth.username) return null;
    return claims;
  } catch {
    return null;
  }
};

export const publicUser = () => ({
  username: config.auth.username,
  name: config.auth.displayName,
  role: "administrator"
});

// fixed window limiter keyed by client address
const attempts = new Map();
const WINDOW_MS = 15 * 60 * 1000;
const MAX_ATTEMPTS = 10;

const tooManyAttempts = (key) => {
  const now = Date.now();
  const entry = attempts.get(key);
  if (!entry || now - entry.start > WINDOW_MS) {
    attempts.set(key, { start: now, count: 1 });
    return false;
  }
  entry.count += 1;
  return entry.count > MAX_ATTEMPTS;
};

setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of attempts) if (now - entry.start > WINDOW_MS) attempts.delete(key);
}, WINDOW_MS).unref();

export const login = (req, res) => {
  if (config.auth.password.length < 8) {
    throw new HttpError(503, "sign in is not configured, set ADMIN_PASSWORD on the server");
  }
  if (tooManyAttempts(req.ip)) {
    throw new HttpError(429, "too many attempts, wait a few minutes");
  }

  const { username, password } = req.body ?? {};
  if (typeof username !== "string" || typeof password !== "string") {
    throw new HttpError(400, "username and password are required");
  }

  // evaluate both so a wrong username costs the same as a wrong password
  const userOk = safeEqual(username, config.auth.username);
  const passOk = safeEqual(password, config.auth.password);
  if (!(userOk && passOk)) throw new HttpError(401, "invalid username or password");

  attempts.delete(req.ip);
  const { token, expiresAt } = issueToken(config.auth.username);
  res.json({ token, expires_at: expiresAt.toISOString(), user: publicUser() });
};

export const requireAuth = (req, res, next) => {
  const header = req.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const claims = token ? verifyToken(token) : null;
  if (!claims) return next(new HttpError(401, "sign in required"));
  req.user = claims;
  return next();
};

// machine to machine: the pipeline orchestrator posts reports with a shared token
export const requireIngestToken = (req, res, next) => {
  if (config.ingestToken.length < 16) {
    return next(new HttpError(503, "report ingest is disabled, set AEGORIA_INGEST_TOKEN"));
  }
  const supplied = req.get("x-aegoria-token") ?? "";
  if (!supplied || !safeEqual(supplied, config.ingestToken)) {
    return next(new HttpError(401, "invalid ingest token"));
  }
  return next();
};
