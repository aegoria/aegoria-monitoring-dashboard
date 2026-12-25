import db from "../db/db.js";
import { record } from "../db/record.js";
import { confirmations } from "../lib/attempts.js";
import { conflict, HttpError, notFound, tooMany } from "../lib/http.js";
import { hashPassword, verifyPassword } from "../lib/passwords.js";
import { hashToken, newDevice, newToken } from "../lib/secrets.js";
import { endSessions } from "./sessionService.js";
import { forgetStopped } from "./stoppedService.js";

// each may do everything the ones before it may
export const ROLES = ["reader", "analyst", "admin"];
const LINK_HOURS = 72;

const PUBLIC = `
  a.id, a.username, a.name, a.role, a.from_environment, a.disabled, a.totp_on AS second_factor, a.last_login,
  a.password IS NOT NULL AS has_password,
  CASE WHEN a.link_expires > NOW() THEN a.link_expires END AS link_expires
`;

export const findAccount = async (username) => {
  const { rows } = await db.query("SELECT * FROM accounts WHERE lower(username) = lower($1)", [username]);
  return rows[0] ?? null;
};

export const lockAccount = async (client, id) => {
  const { rows } = await client.query("SELECT * FROM accounts WHERE id = $1 FOR UPDATE", [id]);
  if (!rows[0]) throw notFound("account");
  return rows[0];
};

const publicAccount = async (client, id) =>
  (await client.query(`SELECT ${PUBLIC} FROM accounts a WHERE a.id = $1`, [id])).rows[0];

// asks for the password again before anything that could lock the owner out, so an unattended console is not enough
export const confirmOwner = async (user, password) => {
  if (typeof password !== "string" || !password) throw new HttpError(400, "your current password is required");
  const wait = confirmations.take(user.id);
  if (wait) throw tooMany("wrong passwords", wait);
  const { rows } = await db.query("SELECT password FROM accounts WHERE id = $1", [user.id]);
  if (!rows[0]?.password || !(await verifyPassword(password, rows[0].password))) {
    await record(db, user, "accounts", "gave a wrong password when asked for it again");
    throw new HttpError(403, "that is not your current password");
  }
  confirmations.forget(user.id);
};

export const changePassword = async (user, current, next) => {
  if (user.from_environment) {
    throw conflict("this account has its password from the server's settings, change ADMIN_PASSWORD there");
  }
  await confirmOwner(user, current);
  const hash = await hashPassword(next);
  return db.transaction(async (client) => {
    const { rows } = await client.query(
      "UPDATE accounts SET password = $2, link_hash = NULL, link_expires = NULL WHERE id = $1 RETURNING *",
      [user.id, hash]
    );
    await endSessions(client, user.id, { except: user.session });
    await forgetStopped(client, user.id);
    await record(client, user, "accounts", "changed their password");
    return { device: newDevice(rows[0]) };
  });
};

// a link lets the owner of an account choose a password, so no admin ever knows one
const giveLink = async (client, id) => {
  const token = newToken();
  const { rows } = await client.query(
    "UPDATE accounts SET link_hash = $2, link_expires = NOW() + make_interval(hours => $3) WHERE id = $1 RETURNING link_expires",
    [id, hashToken(token), LINK_HOURS]
  );
  return { token, expires_at: rows[0].link_expires };
};

const VALID_LINK = "link_hash = $1 AND link_expires > NOW() AND NOT disabled";
const deadLink = () => new HttpError(404, "this link does not work any more, ask an admin for a new one");

export const findLink = async (token) => {
  const { rows } = await db.query(`SELECT username, name FROM accounts WHERE ${VALID_LINK}`, [hashToken(token)]);
  if (!rows[0]) throw deadLink();
  return rows[0];
};

export const choosePassword = async (token, password, address) => {
  const hash = await hashPassword(password);
  return db.transaction(async (client) => {
    const { rows } = await client.query(
      `UPDATE accounts SET password = $2, link_hash = NULL, link_expires = NULL WHERE ${VALID_LINK} RETURNING id, username`,
      [hashToken(token), hash]
    );
    if (!rows[0]) throw deadLink();
    const [{ id, username }] = rows;
    await endSessions(client, id);
    await forgetStopped(client, id);
    await record(client, { username, address }, "accounts", "chose a password with a link");
    return { username };
  });
};

export const fetchAccounts = async () => {
  const { rows } = await db.query(`
    SELECT ${PUBLIC}, (SELECT COUNT(*)::int FROM sessions s WHERE s.account_id = a.id AND s.expires_at > NOW()) AS sessions
    FROM accounts a ORDER BY a.disabled, a.username
  `);
  return rows;
};

export const createAccount = (admin, { username, name, role }) =>
  db.transaction(async (client) => {
    const { rows } = await client.query(
      "INSERT INTO accounts (username, name, role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING id",
      [username, name, role]
    );
    if (!rows[0]) throw conflict(`there is an account called ${username} already`);
    const link = await giveLink(client, rows[0].id);
    await record(client, admin, "accounts", `created the account ${username} as ${role}`);
    return { account: await publicAccount(client, rows[0].id), link };
  });

// the account from the environment is the way back in when everything else is lost, and nobody can take their own
// rights away by mistake, so there is always an admin left
const lockOther = async (client, admin, id) => {
  const account = await lockAccount(client, id);
  if (account.from_environment) throw conflict("this account comes from the server's settings and is changed there");
  if (account.id === admin.id) throw conflict("you cannot do this to your own account, ask another admin");
  return account;
};

export const changeAccount = (admin, id, { name, role, disabled }) =>
  db.transaction(async (client) => {
    const { username, ...before } = await lockOther(client, admin, id);
    const done = [];
    if (name !== undefined && name !== before.name) done.push(`renamed ${username} from ${before.name} to ${name}`);
    if (role !== undefined && role !== before.role) done.push(`changed the role of ${username} from ${before.role} to ${role}`);
    if (disabled !== undefined && disabled !== before.disabled) done.push(`${disabled ? "disabled" : "enabled"} the account ${username}`);
    if (done.length > 0) {
      await client.query(
        "UPDATE accounts SET name = COALESCE($2, name), role = COALESCE($3, role), disabled = COALESCE($4, disabled) WHERE id = $1",
        [id, name, role, disabled]
      );
      if (disabled) await endSessions(client, id);
      await record(client, admin, "accounts", done.join(", "));
    }
    return publicAccount(client, id);
  });

export const newLink = (admin, id) =>
  db.transaction(async (client) => {
    const account = await lockOther(client, admin, id);
    if (account.disabled) throw conflict("the account is disabled");
    const link = await giveLink(client, id);
    await record(client, admin, "accounts", `made a link for ${account.username} to choose a new password`);
    return { account: await publicAccount(client, id), link };
  });

export const endSessionsOf = (admin, id, only) =>
  db.transaction(async (client) => {
    const { username } = await lockAccount(client, id);
    const ended = await endSessions(client, id, { only });
    if (ended > 0) await record(client, admin, "accounts", `ended ${ended === 1 ? "a session" : `${ended} sessions`} of ${username}`);
    return ended;
  });
