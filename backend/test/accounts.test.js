import assert from "node:assert/strict";
import { after, before, beforeEach, test } from "node:test";

import { PASSWORD, sample, start } from "./server.js";

let server, app, base, call, config, db, signIn;
let attempts, takeOverOperator, passwords;

before(async () => {
  server = await start("aegoria_test_accounts");
  ({ app, base, call, config, db, signIn } = server);
  await call("/health");
  ({ takeOverOperator } = await import("../src/db/operator.js"));
  ({ attempts } = await import("../src/auth.js"));
  passwords = await import("../src/lib/passwords.js");
});

beforeEach(async () => {
  attempts.clear();
  await db.query("DELETE FROM sessions");
  await db.query("TRUNCATE incident_notes, incidents, alerts, audit_logs, reports RESTART IDENTITY CASCADE");
});

after(() => server?.stop());

const admin = async () => (await signIn("admin", PASSWORD)).body.token;

test("the account from the server's settings is an admin, and its password is nowhere to be read", async () => {
  const { status, body } = await signIn(" Admin ", PASSWORD);
  assert.equal(status, 200);
  assert.deepEqual([body.user.username, body.user.role, body.user.from_environment], ["admin", "admin", true]);
  assert.ok(!/"password"|scrypt|hash|secret/.test(JSON.stringify(body)));
  const { rows } = await db.query("SELECT a.password, s.token_hash FROM accounts a JOIN sessions s ON s.account_id = a.id");
  assert.match(rows[0].password, /^scrypt\$1024\$8\$3\$/);
  assert.notEqual(rows[0].token_hash.trim(), body.token);
});

test("a password stays valid when the cost of new ones goes up", async () => {
  const cheap = await passwords.hashPassword(PASSWORD);
  const { N } = passwords.COST;
  passwords.COST.N = 2 ** 15;
  try {
    const dear = await passwords.hashPassword(PASSWORD);
    assert.match(dear, /^scrypt\$32768\$8\$3\$/);
    assert.notEqual(cheap, dear);
    for (const stored of [cheap, dear]) {
      assert.equal(await passwords.verifyPassword(PASSWORD, stored), true);
      assert.equal(await passwords.verifyPassword(`${PASSWORD} `, stored), false);
    }
  } finally {
    passwords.COST.N = N;
  }
});

test("a wrong name and a wrong password look the same", async () => {
  const answers = await Promise.all([signIn("admin", "no idea at all"), signIn("nobody", "no idea at all"), signIn("nobody", "")]);
  assert.deepEqual(answers.map((a) => a.status), [401, 401, 401]);
  assert.equal(answers[0].body.error, answers[1].body.error);
  for (const body of [{}, { username: "admin" }, { username: ["admin"], password: PASSWORD }, { username: "admin", password: { length: 9 } }]) {
    assert.equal((await call("/auth/login", { method: "POST", body })).status, 400);
  }
});

// every route of the app with its method, read from express itself, so a new one cannot be forgotten here
const routes = (stack = app._router.stack, prefix = "") =>
  stack.flatMap((layer) => {
    if (layer.route) return Object.keys(layer.route.methods).map((method) => [method.toUpperCase(), prefix + layer.route.path]);
    const mounted = /^\^((?:\\\/[\w-]+)*)/.exec(layer.regexp.source)[1].replaceAll("\\", "");
    return layer.handle.stack ? routes(layer.handle.stack, prefix + mounted) : [];
  });

const EXAMPLES = { devices: "web-prod-01", addresses: "203.0.113.66", cases: "C0024", groups: "G0016", software: "S0154", techniques: "T1110" };
const filled = (pattern) => pattern.replace(/:\w+/g, EXAMPLES[pattern.split("/")[1]] ?? "1");
const OPEN = ["GET /", "GET /health", "POST /auth/login"];

test("a stranger gets in nowhere", async () => {
  await server.ingest(sample());
  const ended = await admin();
  await call("/auth/logout", { method: "POST", as: ended });
  const strangers = { nobody: undefined, "an ended session": ended, "the pipeline's token": config.ingestToken, "a guess": "x".repeat(43) };

  const all = routes();
  assert.ok(all.length > 40, `${all.length} routes`);
  for (const [method, pattern] of all) {
    const name = `${method} ${pattern}`;
    if (OPEN.includes(name)) continue;
    for (const [who, as] of Object.entries(strangers)) {
      const { status } = await call(filled(pattern), { method, as, body: method === "GET" ? undefined : {} });
      assert.equal(status, 401, `${name} answers ${who} with ${status}`);
    }
  }
});

test("sessions can be listed and ended", async () => {
  const [as, second] = [await admin(), (await signIn("admin", PASSWORD, {}, { "User-Agent": "the laptop" })).body.token];
  const { body: list } = await call("/auth/sessions", { as });
  assert.equal(list.length, 2);
  assert.deepEqual(list.map((s) => s.current).sort(), [false, true]);
  const laptop = list.find((s) => s.agent === "the laptop");
  assert.equal(laptop.address, "127.0.0.1");
  assert.ok(!JSON.stringify(list).includes("hash"));

  assert.equal((await call("/auth/sessions/9999", { method: "DELETE", as })).status, 404);
  assert.equal((await call(`/auth/sessions/${laptop.id}`, { method: "DELETE", as })).status, 200);
  assert.equal((await call("/incidents", { as: second })).status, 401);
  assert.equal((await call("/incidents", { as })).status, 200);

  const live = await fetch(`${base}/live`, { headers: { Authorization: `Bearer ${await admin()}` } });
  const reader = live.body.getReader();
  await reader.read();
  assert.equal((await call("/auth/sessions", { method: "DELETE", as })).body.ended, 1);
  assert.equal((await reader.read()).done, true); // what it had open is closed

  assert.equal((await call("/auth/logout", { method: "POST", as })).status, 200);
  assert.equal((await call("/auth/me", { as })).status, 401); // the token is worth nothing after signing out
});

test("sessions end by themselves", async () => {
  const as = await admin();
  await db.query("UPDATE sessions SET expires_at = NOW() - interval '1 second'");
  assert.equal((await call("/auth/me", { as })).status, 401);
  await admin();
  assert.equal((await db.query("SELECT COUNT(*)::int AS n FROM sessions")).rows[0].n, 1);
});

test("the server's settings stay in charge of their account", async () => {
  const restart = () => db.transaction(takeOverOperator);
  const { auth } = config;
  const was = { ...auth };
  try {
    const old = await admin();
    await restart();
    assert.equal((await call("/auth/me", { as: old })).status, 200); // nothing changed, so nobody is signed out

    auth.password = "a new one from the settings";
    await restart();
    assert.equal((await call("/auth/me", { as: old })).status, 401);
    assert.equal((await signIn("admin", PASSWORD)).status, 401);
    assert.equal((await signIn("admin", auth.password)).status, 200);

    auth.password = "";
    await restart();
    const off = await signIn("admin", "");
    assert.equal(off.status, 503);
    assert.match(off.body.error, /ADMIN_PASSWORD/);

    auth.password = PASSWORD;
    await restart();
    const former = await admin();
    auth.username = "Édith";
    await restart();
    assert.equal((await signIn("Édith", PASSWORD)).status, 200);
    const { rows } = await db.query("SELECT username, disabled, from_environment FROM accounts ORDER BY id");
    assert.deepEqual(rows.map((r) => Object.values(r)), [["admin", true, false], ["Édith", false, true]]);
    assert.equal((await signIn("admin", PASSWORD)).status, 403);
    await db.query("UPDATE accounts SET disabled = FALSE");
    assert.equal((await call("/auth/me", { as: former })).status, 401); // what it had open does not come back
  } finally {
    Object.assign(auth, was);
    await db.query("DELETE FROM accounts WHERE from_environment");
    await restart();
  }
});
