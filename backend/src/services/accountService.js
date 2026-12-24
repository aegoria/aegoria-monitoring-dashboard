import db from "../db/db.js";

export const findAccount = async (username) => {
  const { rows } = await db.query("SELECT * FROM accounts WHERE lower(username) = lower($1)", [username]);
  return rows[0] ?? null;
};
