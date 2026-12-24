import config from "./config.js";
import { badRequest, handle, HttpError } from "./lib/http.js";
import { hashPassword, verifyPassword } from "./lib/passwords.js";
import { newToken, safeEqual } from "./lib/secrets.js";
import { findAccount, ROLES } from "./services/accountService.js";
import { recordFailure } from "./services/recordService.js";
import { createSession, findSession } from "./services/sessionService.js";

export const publicUser = ({ id, username, name, role, from_environment }) => ({ id, username, name, role, from_environment });

// fixed window limiter keyed by client address
export const attempts = new Map();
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

// names that do not exist take as long to refuse as wrong passwords
const NOBODY = await hashPassword(newToken());

export const login = async (req, res) => {
  const { username, password } = req.body ?? {};
  if (typeof username !== "string" || typeof password !== "string" || !username.trim() || username.length > 200) {
    throw badRequest("username and password are required");
  }
  if (tooManyAttempts(req.ip)) throw new HttpError(429, "too many attempts, wait a few minutes");
  const account = await findAccount(username.trim());
  if (account?.from_environment && !account.password) {
    throw new HttpError(503, "sign in is not set up, set ADMIN_PASSWORD on the server to at least 8 characters");
  }

  const right = await verifyPassword(password, account?.password ?? NOBODY);
  if (!right || !account?.password) {
    // people type their password into the wrong field, so a name that does not exist is not written down
    await recordFailure({ address: req.ip }, account ? `failed to sign in as ${account.username}` : "failed to sign in with a name that does not exist");
    throw new HttpError(401, "wrong username or password");
  }
  if (account.disabled) throw new HttpError(403, "this account is disabled, ask an admin");

  attempts.delete(req.ip);

  const agent = req.get("user-agent")?.slice(0, 300) ?? null;
  const session = await createSession(account, { address: req.ip, agent });
  res.json({ ...session, user: publicUser(account) });
};

export const requireAuth = handle(async (req, res, next) => {
  const header = req.get("authorization") ?? "";
  req.user = header.startsWith("Bearer ") ? await findSession(header.slice(7), req.ip) : null;
  if (!req.user) throw new HttpError(401, "sign in required");
  next();
});

export const atLeast = (role) => (req, res, next) => {
  const enough = ROLES.indexOf(req.user.role) >= ROLES.indexOf(role);
  next(enough ? undefined : new HttpError(403, `this needs the role ${role}, yours is ${req.user.role}`));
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
