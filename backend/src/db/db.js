import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

import config from "../config.js";
import { takeOverOperator } from "./operator.js";

const { Pool, Client } = pg;

const here = path.dirname(fileURLToPath(import.meta.url));
export const DATABASE_DIR = path.resolve(here, "../../../database");

// thrown when postgres cannot be reached, the error handler turns it into a 503
export class DatabaseUnavailable extends Error {}

// timestamps are stored without a zone and always mean utc, on both sides of the wire
pg.types.setTypeParser(1114, (value) => new Date(`${value.replace(" ", "T")}Z`));
const UTC = "-c timezone=UTC";

const pool = new Pool({ ...config.db, options: UTC, max: 10, idleTimeoutMillis: 30_000 });
pool.on("error", (err) => console.error("[db] idle client error:", err.message));

const quoteIdentifier = (value) => `"${String(value).replace(/"/g, '""')}"`;

const createDatabaseIfMissing = async () => {
  const admin = new Client({ ...config.db, options: UTC, database: "postgres" });
  await admin.connect();
  try {
    const { rowCount } = await admin.query("SELECT 1 FROM pg_database WHERE datname = $1", [
      config.db.database
    ]);
    if (rowCount === 0) {
      const name = quoteIdentifier(config.db.database);
      // windows installs default to win1252, which cannot store the unicode in reports
      try {
        await admin.query(`CREATE DATABASE ${name} ENCODING 'UTF8' TEMPLATE template0`);
      } catch (err) {
        console.warn(`[db] utf8 create failed (${err.message}), using server defaults`);
        await admin.query(`CREATE DATABASE ${name}`);
      }
      console.log(`[db] created database ${config.db.database}`);
    }
  } finally {
    await admin.end();
  }
};

export const runSqlFile = async (name) => {
  const sql = await readFile(path.join(DATABASE_DIR, name), "utf8");
  await pool.query(sql);
};

// runs fn(client) inside begin/commit, rolling back on any error
const inTransaction = async (fn) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
};

const initialize = async () => {
  try {
    const client = await pool.connect();
    client.release();
  } catch (err) {
    // 3d000: database does not exist. postgres hangs up after saying so, and windows can lose the words. what is left
    // then is a reset, or an end without a code
    if (err.code && !["3D000", "ECONNRESET"].includes(err.code)) throw err;
    await createDatabaseIfMissing();
  }
  await runSqlFile("schema.sql");
  await inTransaction(takeOverOperator);
  const { rows } = await pool.query(
    "SELECT pg_encoding_to_char(encoding) AS enc FROM pg_database WHERE datname = current_database()"
  );
  if (rows[0].enc !== "UTF8") {
    console.warn(
      `[db] database encoding is ${rows[0].enc}, not utf8: reports with unicode will be rejected. ` +
        "recreate it with ENCODING 'UTF8' TEMPLATE template0"
    );
  }
  console.log(`[db] connected to ${config.db.database} on ${config.db.host}:${config.db.port}`);
};

// first caller triggers init, a failure is forgotten so the next request retries
let ready = null;
export const ensureReady = () => {
  if (!ready) {
    ready = initialize().catch((err) => {
      ready = null;
      console.error(`[db] not ready: ${err.message}`);
      throw new DatabaseUnavailable(err.message);
    });
  }
  return ready;
};

const CONNECTION_ERRORS = new Set(["ECONNREFUSED", "ENOTFOUND", "ETIMEDOUT", "57P01", "57P03"]);

const guard = async (fn) => {
  await ensureReady();
  try {
    return await fn();
  } catch (err) {
    if (CONNECTION_ERRORS.has(err.code)) throw new DatabaseUnavailable(err.message);
    throw err;
  }
};

const db = {
  query: (text, values) => guard(() => pool.query(text, values)),

  transaction: (fn) => guard(() => inTransaction(fn)),

  ping: async () => {
    try {
      await ensureReady();
      await pool.query("SELECT 1");
      return true;
    } catch {
      return false;
    }
  },

  end: () => pool.end()
};

export default db;
