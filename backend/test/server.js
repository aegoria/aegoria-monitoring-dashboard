// starts the api for a test, on a database of its own that is dropped and created again here.
// DB_HOST, DB_PORT, DB_USER and DB_PASSWORD say where, DB_NAME is ignored
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import http from "node:http";
import pg from "pg";

export const PASSWORD = "correct horse";
const INGEST_TOKEN = "t".repeat(20);

const fixture = JSON.parse(await readFile(new URL("fixtures/report.json", import.meta.url), "utf8"));
export const sample = () => structuredClone(fixture);

export const start = async (database, env = {}) => {
  Object.assign(process.env, {
    DB_NAME: database,
    ADMIN_USERNAME: "admin",
    ADMIN_PASSWORD: PASSWORD,
    AUTH_SECRET: "s".repeat(40),
    AEGORIA_INGEST_TOKEN: INGEST_TOKEN,
    AEGORIA_RUST_URL: "http://127.0.0.1:9",
    AEGORIA_AI_URL: "http://127.0.0.1:9",
    ...env
  });
  const { default: config } = await import("../src/config.js");
  const { COST } = await import("../src/lib/passwords.js");
  COST.N = 2 ** 10; // or hundreds of sign ins would take minutes
  const admin = new pg.Client({ ...config.db, database: "postgres" });
  await admin.connect();
  await admin.query(`DROP DATABASE IF EXISTS ${database}`);
  await admin.end();

  const { default: app } = await import("../src/app.js");
  const { default: db } = await import("../src/db/db.js");
  const api = http.createServer(app).listen(0, "127.0.0.1");
  await once(api, "listening");
  const base = `http://127.0.0.1:${api.address().port}`;

  const call = async (path, { method = "GET", body, headers = {}, as } = {}) => {
    const response = await fetch(base + path, {
      method,
      // a connection that stays open leaves a timer in fetch. a test that replaces the timers cannot stop it any more,
      // and when it goes off the whole run fails, seconds after the last test passed
      headers: { Connection: "close", ...(as && { Authorization: `Bearer ${as}` }), ...(body !== undefined && { "Content-Type": "application/json" }), ...headers },
      body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body)
    });
    const text = await response.text();
    const json = response.headers.get("content-type")?.includes("json");
    return { status: response.status, headers: response.headers, body: json ? JSON.parse(text) : text };
  };

  return {
    app, base, call, config, db,
    ingest: (report, key = INGEST_TOKEN) => call("/reports", { method: "POST", body: report, headers: { "X-Aegoria-Token": key } }),
    signIn: (username, password, more = {}, headers = {}) =>
      call("/auth/login", { method: "POST", body: { username, password, ...more }, headers }),
    stop: async () => {
      api.closeAllConnections();
      api.close();
      await db.end();
    }
  };
};
