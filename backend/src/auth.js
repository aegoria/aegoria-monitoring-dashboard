import config from "./config.js";
import { atAccount, fromPlace, network } from "./lib/attempts.js";
import { badRequest, handle, HttpError, tooMany } from "./lib/http.js";
import { hashPassword, verifyPassword } from "./lib/passwords.js";
import { deviceOf, newDevice, newToken, safeEqual } from "./lib/secrets.js";
import { findAccount, ROLES } from "./services/accountService.js";
import { recordFailure } from "./services/recordService.js";
import { createSession, findSession } from "./services/sessionService.js";

export const publicUser = ({ id, username, name, role, from_environment }) => ({ id, username, name, role, from_environment });

// names that do not exist take as long to refuse as wrong passwords
const NOBODY = await hashPassword(newToken());

export const login = async (req, res) => {
  const { username, password, device } = req.body ?? {};
  if (typeof username !== "string" || typeof password !== "string" || !username.trim() || username.length > 200) {
    throw badRequest("username and password are required");
  }
  const name = username.trim().toLowerCase(); // for counting. postgres has its own idea of the lower case of an É
  const account = await findAccount(username.trim());
  if (account?.from_environment && !account.password) {
    throw new HttpError(503, "sign in is not set up, set ADMIN_PASSWORD on the server to at least 8 characters");
  }

  // a browser that signed in to this account before is a place of its own, so not even somebody at the same
  // address can use up its attempts
  const known = account && deviceOf(account.id, device);
  const place = known ? `device ${known}` : network(req.ip);
  const wait = atAccount.take(`${place} ${name}`) || fromPlace.take(place);
  if (wait) throw tooMany("failed attempts from here", wait);

  const right = await verifyPassword(password, account?.password ?? NOBODY);
  if (!right || !account?.password) {
    // people type their password into the wrong field, so a name that does not exist is not written down
    await recordFailure({ address: req.ip }, account ? `failed to sign in as ${account.username}` : "failed to sign in with a name that does not exist");
    throw new HttpError(401, "wrong username or password");
  }
  fromPlace.giveBack(place);
  if (account.disabled) throw new HttpError(403, "this account is disabled, ask an admin");

  atAccount.forget(`${place} ${name}`);

  const agent = req.get("user-agent")?.slice(0, 300) ?? null;
  const session = await createSession(account, { address: req.ip, agent });
  res.json({
    ...session,
    user: publicUser(account),
    device: known ? device : newDevice(account.id)
  });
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
