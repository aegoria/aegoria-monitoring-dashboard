import db from "../db/db.js";
import { record } from "../db/record.js";
import { notFound } from "../lib/http.js";
import { publish } from "../lib/live.js";

const TOLD_AT_ONCE = 3; // wrong codes
const KEPT = 20;

// one or two wrong codes are a typo, if the same address gets in soon after. everything else is told
const TOLD = `(wrong_codes >= ${TOLD_AT_ONCE} OR first_at < CURRENT_TIMESTAMP - interval '10 minutes')`;

// somebody had the right password, and then a wrong code or none. there is no clearer sign that a password is out
export const noteStopped = async (account, address, wrongCodes) => {
  const { rows } = await db.query(
    `INSERT INTO stopped_sign_ins AS s (account_id, address, wrong_codes) VALUES ($1, $2, $3)
     ON CONFLICT (account_id, address) DO UPDATE SET wrong_codes = s.wrong_codes + $3, last_at = CURRENT_TIMESTAMP
     RETURNING wrong_codes`,
    [account.id, address, wrongCodes]
  );
  await db.query(
    `DELETE FROM stopped_sign_ins WHERE account_id = $1 AND address IN
       (SELECT address FROM stopped_sign_ins WHERE account_id = $1 ORDER BY last_at DESC, address OFFSET $2)`,
    [account.id, KEPT]
  );
  if (wrongCodes > 0 && rows[0].wrong_codes === TOLD_AT_ONCE) publish("sign ins");
};

export const forgetTypos = (account, address) =>
  db.query(`DELETE FROM stopped_sign_ins WHERE account_id = $1 AND address = $2 AND NOT ${TOLD}`, [account.id, address]);

// for a new password, whoever knew the old one does not know it
export const forgetStopped = (client, accountId) => client.query("DELETE FROM stopped_sign_ins WHERE account_id = $1", [accountId]);

// everybody is told about their own account, an admin about all of them
export const fetchStopped = async (user) => {
  const { rows } = await db.query(
    `SELECT s.account_id, a.username, a.name, s.address, s.wrong_codes, s.last_at
     FROM stopped_sign_ins s JOIN accounts a ON a.id = s.account_id
     WHERE (a.id = $1 OR $2) AND NOT a.disabled AND ${TOLD}
     ORDER BY s.last_at DESC, s.address`,
    [user.id, user.role === "admin"]
  );
  return rows;
};

// only the owner can say so. an admin gives them a new password if it was somebody else
export const claimStopped = async (user, address) => {
  await db.transaction(async (client) => {
    const { rowCount } = await client.query("DELETE FROM stopped_sign_ins WHERE account_id = $1 AND address = $2", [user.id, address]);
    if (!rowCount) throw notFound("sign in");
    await record(client, user, "sign in", `said it was them who had the right password but no right code at ${address}`);
  });
  publish("sign ins");
};
