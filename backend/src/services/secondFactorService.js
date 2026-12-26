import crypto from "node:crypto";

import config from "../config.js";
import db from "../db/db.js";
import { record } from "../db/record.js";
import { confirmations } from "../lib/attempts.js";
import { conflict, HttpError, tooMany } from "../lib/http.js";
import { decrypt, encrypt, hashToken, newDevice } from "../lib/secrets.js";
import { base32, newRecoveryCodes, plainRecoveryCode, stepOf } from "../lib/totp.js";
import { confirmOwner, lockAccount } from "./accountService.js";

const PURPOSE = "second factor";
const isAppCode = (code) => /^\d{6}$/.test(code);

export const startSecondFactor = async (user, password) => {
  if (config.auth.secretIsTemporary) {
    throw conflict("set AUTH_SECRET on the server first. without it nobody with a second factor could sign in after a restart");
  }
  await confirmOwner(user, password);
  const secret = crypto.randomBytes(20);
  const { rowCount } = await db.query("UPDATE accounts SET totp_secret = $2 WHERE id = $1 AND NOT totp_on", [user.id, encrypt(secret, PURPOSE)]);
  if (!rowCount) throw conflict("there is a second factor already, turn it off first");
  const text = base32(secret);
  return {
    secret: text,
    uri: `otpauth://totp/${encodeURIComponent(`aegoria:${user.username}`)}?secret=${text}&issuer=aegoria`
  };
};

// it is on only after a first code, so an app that was set up wrong locks nobody out. the browser this is done in
// stays a known one
export const confirmSecondFactor = (user, code) =>
  db.transaction(async (client) => {
    const account = await lockAccount(client, user.id);
    if (account.totp_on || !account.totp_secret) throw conflict("start setting up the second factor first");
    const wait = confirmations.take(user.id);
    if (wait) throw tooMany("wrong codes", wait);
    const step = isAppCode(code) ? stepOf(decrypt(account.totp_secret, PURPOSE), code) : undefined;
    if (step === undefined) throw new HttpError(403, "that code does not fit. is the clock of your phone right?");
    confirmations.forget(user.id);

    const recovery = newRecoveryCodes();
    await client.query("UPDATE accounts SET totp_on = TRUE, totp_step = $2 WHERE id = $1", [user.id, step]);
    await client.query("DELETE FROM recovery_codes WHERE account_id = $1", [user.id]);
    await client.query("INSERT INTO recovery_codes (account_id, code_hash) SELECT $1, unnest($2::text[])", [
      user.id,
      recovery.map((c) => hashToken(plainRecoveryCode(c)))
    ]);
    await record(client, user, "accounts", "turned on their second factor");
    return { recovery_codes: recovery, device: newDevice({ ...account, totp_on: true }) };
  });

const remove = async (client, id) => {
  await client.query("UPDATE accounts SET totp_on = FALSE, totp_secret = NULL WHERE id = $1", [id]);
  await client.query("DELETE FROM recovery_codes WHERE account_id = $1", [id]);
};

export const stopSecondFactor = async (user, password) => {
  await confirmOwner(user, password);
  return db.transaction(async (client) => {
    const account = await lockAccount(client, user.id);
    await remove(client, user.id);
    await record(client, user, "accounts", "turned off their second factor");
    return { device: newDevice({ ...account, totp_on: false }) };
  });
};

// for somebody who lost their phone and the recovery codes
export const removeSecondFactorOf = (admin, id) =>
  db.transaction(async (client) => {
    const account = await lockAccount(client, id);
    if (account.id === admin.id) throw conflict("turn off your own second factor on your account page");
    if (!account.totp_on) return;
    await remove(client, id);
    await record(client, admin, "accounts", `removed the second factor of ${account.username}`);
  });

// checks a code when signing in and uses it up, none works twice. returns how it was given, null when it is wrong
export const spendCode = async (account, text) => {
  const code = text.replace(/\s/g, "");
  if (isAppCode(code)) {
    let secret;
    try {
      secret = decrypt(account.totp_secret, PURPOSE);
    } catch {
      throw conflict("codes cannot be checked because AUTH_SECRET was changed on the server, use a recovery code");
    }
    const step = stepOf(secret, code);
    if (step === undefined) return null;
    const { rowCount } = await db.query("UPDATE accounts SET totp_step = $2 WHERE id = $1 AND totp_step < $2", [account.id, step]);
    return rowCount ? "signed in with a second factor" : null;
  }
  const { rowCount } = await db.query("DELETE FROM recovery_codes WHERE account_id = $1 AND code_hash = $2", [
    account.id,
    hashToken(plainRecoveryCode(code))
  ]);
  if (!rowCount) return null;
  const { rows } = await db.query("SELECT COUNT(*)::int AS n FROM recovery_codes WHERE account_id = $1", [account.id]);
  return `signed in with a recovery code, ${rows[0].n} left`;
};
