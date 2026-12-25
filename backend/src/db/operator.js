import config from "../config.js";
import { hashPassword, verifyPassword } from "../lib/passwords.js";
import { record } from "./record.js";

// the account named in the environment has its password from there. this takes both over on every start. when
// ADMIN_USERNAME changes, the account it named before stays for the history, but disabled
export const takeOverOperator = async (client) => {
  const { username, password, displayName } = config.auth;
  await client.query("SELECT pg_advisory_xact_lock(7270013)");
  const { rows: former } = await client.query(
    `UPDATE accounts SET from_environment = FALSE, disabled = TRUE
     WHERE from_environment AND lower(username) <> lower($1) RETURNING username`,
    [username]
  );
  const { rows } = await client.query("SELECT * FROM accounts WHERE lower(username) = lower($1)", [username]);
  const [known] = rows;
  const usable = password.length >= 8;
  const same = known?.password && usable ? await verifyPassword(password, known.password) : !known?.password && !usable;
  await client.query(
    `INSERT INTO accounts (username, name, role, from_environment, password) VALUES ($1, $2, 'admin', TRUE, $3)
     ON CONFLICT (lower(username)) DO UPDATE SET username = $1, name = $2, role = 'admin', from_environment = TRUE,
       password = $3, disabled = FALSE, link_hash = NULL, link_expires = NULL`,
    [username, displayName, same ? (known?.password ?? null) : usable ? await hashPassword(password) : null]
  );
  if (known && !same) {
    await client.query("DELETE FROM sessions WHERE account_id = $1", [known.id]);
    await client.query("DELETE FROM stopped_sign_ins WHERE account_id = $1", [known.id]);
  }
  // or they would be good again if somebody enables the former account
  await client.query("DELETE FROM sessions s USING accounts a WHERE a.id = s.account_id AND a.disabled");

  const changed = [
    ...former.map((f) => `disabled the account ${f.username}, ADMIN_USERNAME names another one now`),
    ...(known?.from_environment ? [] : [`made ${username} the admin from the server's settings`]),
    ...(known?.from_environment && !same ? [`changed the password of ${username} to the one in the server's settings`] : [])
  ];
  for (const what of changed) await record(client, {}, "accounts", what);
};
