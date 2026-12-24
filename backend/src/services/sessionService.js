import config from "../config.js";
import db from "../db/db.js";
import { record } from "../db/record.js";
import { notFound } from "../lib/http.js";
import { endStreams } from "../lib/live.js";
import { hashToken, newToken } from "../lib/secrets.js";

export const createSession = async (account, { address, agent }, how) => {
  await db.query("DELETE FROM sessions WHERE expires_at < NOW()");
  return db.transaction(async (client) => {
    const token = newToken();
    const { rows } = await client.query(
      `INSERT INTO sessions (account_id, token_hash, address, agent, expires_at)
       VALUES ($1, $2, $3, $4, NOW() + make_interval(secs => $5)) RETURNING expires_at`,
      [account.id, hashToken(token), address, agent, config.auth.ttlSeconds]
    );
    await client.query("UPDATE accounts SET last_login = NOW() WHERE id = $1", [account.id]);
    await record(client, { username: account.username, address }, "sign in", how);
    return { token, expires_at: rows[0].expires_at };
  });
};

// who a token belongs to. read from the database every time, so a changed role or a disabled account counts at once
export const findSession = async (token, address) => {
  const { rows } = await db.query(
    `SELECT s.id AS session, s.expires_at, s.last_seen < NOW() - interval '1 minute' AS stale,
            a.id, a.username, a.name, a.role, a.from_environment, a.totp_on AS second_factor
     FROM sessions s JOIN accounts a ON a.id = s.account_id
     WHERE s.token_hash = $1 AND s.expires_at > NOW() AND NOT a.disabled`,
    [hashToken(token)]
  );
  if (!rows[0]) return null;
  const { stale, ...user } = rows[0];
  if (stale) await db.query("UPDATE sessions SET last_seen = NOW(), address = $2 WHERE id = $1", [user.session, address]);
  return { ...user, address };
};

export const fetchSessions = async (accountId) => {
  const { rows } = await db.query(
    `SELECT id, address, agent, created_at, last_seen, expires_at FROM sessions
     WHERE account_id = $1 AND expires_at > NOW() ORDER BY last_seen DESC, id DESC`,
    [accountId]
  );
  return rows;
};

// all sessions of an account, or only one of them, or all except one. the live streams they hold open end with them
export const endSessions = async (client, accountId, { only = null, except = null } = {}) => {
  const { rows } = await client.query(
    `DELETE FROM sessions
     WHERE account_id = $1 AND ($2::int IS NULL OR id = $2) AND ($3::int IS NULL OR id <> $3) RETURNING id`,
    [accountId, only, except]
  );
  if (only && rows.length === 0) throw notFound("session");
  endStreams(rows.map((r) => r.id));
  return rows.length;
};

export const signOut = (user) =>
  db.transaction(async (client) => {
    await endSessions(client, user.id, { only: user.session });
    await record(client, user, "sign in", "signed out");
  });

export const endOwnSessions = (user, only) =>
  db.transaction(async (client) => {
    const ended = await endSessions(client, user.id, only ? { only } : { except: user.session });
    if (ended > 0) await record(client, user, "sign in", ended === 1 ? "ended a session of their own" : `ended ${ended} sessions of their own`);
    return ended;
  });
