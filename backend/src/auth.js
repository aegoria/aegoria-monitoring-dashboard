import config from "./config.js";
import db from "./db/db.js";
import { record } from "./db/record.js";
import { atAccount, codes, fromPlace, network } from "./lib/attempts.js";
import { badRequest, handle, HttpError, tooMany } from "./lib/http.js";
import { hashPassword, verifyPassword } from "./lib/passwords.js";
import { credentialsOf, deviceOf, newDevice, newToken, safeEqual } from "./lib/secrets.js";
import { findAccount, ROLES } from "./services/accountService.js";
import { recordFailure } from "./services/recordService.js";
import { spendCode } from "./services/secondFactorService.js";
import { createSession, findSession } from "./services/sessionService.js";
import { forgetTypos, noteStopped } from "./services/stoppedService.js";

export const publicUser = ({ id, username, name, role, from_environment, second_factor }) => ({
  id, username, name, role, from_environment, second_factor
});

// names that do not exist take as long to refuse as wrong passwords
const NOBODY = await hashPassword(newToken());

export const login = async (req, res) => {
  const { username, password, code, device } = req.body ?? {};
  if (typeof username !== "string" || typeof password !== "string" || !username.trim() || username.length > 200) {
    throw badRequest("username and password are required");
  }
  if (code !== undefined && (typeof code !== "string" || code.length > 40)) throw badRequest("that is not a code");
  const name = username.trim().toLowerCase(); // for counting. postgres has its own idea of the lower case of an É
  const account = await findAccount(username.trim());
  if (account?.from_environment && !account.password) {
    throw new HttpError(503, "sign in is not set up, set ADMIN_PASSWORD on the server to at least 8 characters");
  }

  // a browser that signed in to this account before is a place of its own, so not even somebody at the same
  // address can use up its attempts
  const known = account && deviceOf(account, device);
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

  let how = "signed in";
  if (account.totp_on) {
    if (!code) {
      atAccount.giveBack(`${place} ${name}`);
      if (!known) {
        await noteStopped(account, req.ip, 0);
        await recordFailure({ address: req.ip }, `had the right password for ${account.username} and was asked for a code`);
      }
      throw new HttpError(401, "enter the code from your authenticator app", { needs: "code" });
    }
    const tries = known ? place : credentialsOf(account); // so a new password starts a new count
    const pause = codes.take(tries);
    if (pause) throw tooMany("wrong codes", pause, ". a new password starts the count again");
    how = await spendCode(account, code);
    if (!how) {
      await noteStopped(account, req.ip, 1);
      // not one of the failures that a flood hides. there are only ever a few of these
      await record(db, { address: req.ip }, "sign in", `had the right password for ${account.username} but a wrong code`);
      throw new HttpError(401, "that code is wrong or was used already", { needs: "code" });
    }
    codes.giveBack(tries);
    await forgetTypos(account, req.ip);
  }
  atAccount.forget(`${place} ${name}`);

  const agent = req.get("user-agent")?.slice(0, 300) ?? null;
  const session = await createSession(account, { address: req.ip, agent }, how);
  res.json({
    ...session,
    user: publicUser({ ...account, second_factor: account.totp_on }),
    device: known ? device : newDevice(account)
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
