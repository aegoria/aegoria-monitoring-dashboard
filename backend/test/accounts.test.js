import assert from "node:assert/strict";
import { after, before, beforeEach, test } from "node:test";

import { PASSWORD, sample, start } from "./server.js";

let server, app, base, call, config, db, signIn;
let attempts, takeOverOperator, passwords;

const GOOD = "a kettle on the third shelf";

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
  await db.query("DELETE FROM accounts WHERE NOT from_environment");
  await db.query("DELETE FROM sessions");
  await db.query("TRUNCATE incident_notes, incidents, alerts, audit_logs, reports RESTART IDENTITY CASCADE");
});

after(() => server?.stop());

const admin = async () => (await signIn("admin", PASSWORD)).body.token;

// makes an account the way people do it: an admin creates it, its owner chooses a password with the link
const join = async (username, role, password = GOOD) => {
  const as = await admin();
  const { body } = await call("/accounts", { method: "POST", as, body: { username, name: `the ${username}`, role } });
  await call("/auth/link", { method: "POST", body: { token: body.link.token, password } });
  const session = await signIn(username, password);
  assert.equal(session.status, 200, JSON.stringify(session.body));
  return { id: body.account.id, token: session.body.token };
};

test("the account from the server's settings is an admin, and its password is nowhere to be read", async () => {
  const { status, body } = await signIn(" Admin ", PASSWORD);
  assert.equal(status, 200);
  assert.deepEqual([body.user.username, body.user.role, body.user.from_environment], ["admin", "admin", true]);
  const list = await call("/accounts", { as: body.token });
  assert.equal(list.body.length, 1);
  assert.ok(!/"password"|scrypt|hash|secret/.test(JSON.stringify(list.body)));
  const { rows } = await db.query("SELECT a.password, s.token_hash FROM accounts a JOIN sessions s ON s.account_id = a.id");
  assert.match(rows[0].password, /^scrypt\$1024\$8\$3\$/);
  assert.notEqual(rows[0].token_hash.trim(), body.token);
});

test("a password stays valid when the cost of new ones goes up", async () => {
  const cheap = await passwords.hashPassword(GOOD);
  const { N } = passwords.COST;
  passwords.COST.N = 2 ** 15;
  try {
    const dear = await passwords.hashPassword(GOOD);
    assert.match(dear, /^scrypt\$32768\$8\$3\$/);
    assert.notEqual(cheap, dear);
    for (const stored of [cheap, dear]) {
      assert.equal(await passwords.verifyPassword(GOOD, stored), true);
      assert.equal(await passwords.verifyPassword(`${GOOD} `, stored), false);
    }
  } finally {
    passwords.COST.N = N;
  }
});

test("a wrong name and a wrong password look the same", async () => {
  await join("sara", "analyst");
  const answers = await Promise.all([signIn("sara", "no idea at all"), signIn("nobody", "no idea at all"), signIn("nobody", "")]);
  assert.deepEqual(answers.map((a) => a.status), [401, 401, 401]);
  assert.equal(answers[0].body.error, answers[1].body.error);
  for (const body of [{}, { username: "admin" }, { username: ["admin"], password: PASSWORD }, { username: "admin", password: { length: 9 } }]) {
    assert.equal((await call("/auth/login", { method: "POST", body })).status, 400);
  }
});

test("an admin creates an account, and only its owner knows the password", async () => {
  const as = await admin();
  const made = await call("/accounts", { method: "POST", as, body: { username: "Sara.K", name: " Sara  K ", role: "analyst" } });
  assert.equal(made.status, 201);
  assert.deepEqual([made.body.account.username, made.body.account.name, made.body.account.has_password], ["sara.k", "Sara K", false]);
  assert.equal((await signIn("sara.k", "")).status, 401);
  assert.equal((await signIn("sara.k", GOOD)).status, 401);

  const link = (body) => call("/auth/link", { method: "POST", body: { token: made.body.link.token, ...body } });
  assert.deepEqual((await link({})).body, { username: "sara.k", name: "Sara K" });
  for (const [password, why] of [["short", /12 characters/], ["x".repeat(500), /200/], ["aaaaaaaaaaaaaaaa", /different/],
    ["i am sara.k, hello", /username/], ["my password is long", /guessed/], [12345678901234, /12 characters/]]) {
    const refused = await link({ password });
    assert.equal(refused.status, 400);
    assert.match(refused.body.error, why);
  }
  assert.equal((await link({ password: GOOD })).status, 200);
  assert.equal((await link({ password: GOOD })).status, 404); // it works once
  assert.equal((await link({})).status, 404);
  assert.equal((await signIn("SARA.K", GOOD)).body.user.role, "analyst");

  const again = await call("/accounts", { method: "POST", as, body: { username: "SARA.k", name: "x", role: "reader" } });
  assert.equal(again.status, 409);
  for (const body of [{ username: "a b", name: "x", role: "reader" }, { username: "bob", name: "", role: "reader" },
    { username: "bob", name: "bob", role: "owner" }, { username: "bob", name: "bob" }, { username: "bob", name: "a\u202eb", role: "reader" }]) {
    assert.equal((await call("/accounts", { method: "POST", as, body })).status, 400, JSON.stringify(body));
  }
});

test("links run out, and a new one replaces the one before", async () => {
  const as = await admin();
  const { body } = await call("/accounts", { method: "POST", as, body: { username: "lee", name: "lee", role: "reader" } });
  const second = await call(`/accounts/${body.account.id}/link`, { method: "POST", as });
  const use = (link) => call("/auth/link", { method: "POST", body: { token: link.token } });
  assert.equal((await use(body.link)).status, 404);
  assert.equal((await use(second.body.link)).status, 200);
  await db.query("UPDATE accounts SET link_expires = NOW() - interval '1 second' WHERE id = $1", [body.account.id]);
  assert.equal((await use(second.body.link)).status, 404);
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
const OPEN = ["GET /", "GET /health", "POST /auth/login", "POST /auth/link"];

test("a stranger gets in nowhere", async () => {
  await server.ingest(sample());
  const { token: ended } = await join("rea", "reader");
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

test("a reader changes nothing, and an analyst no accounts", async () => {
  const [reader, analyst] = [await join("rea", "reader"), await join("ana", "analyst")];
  let refused = 0;
  for (const [method, pattern] of routes()) {
    const name = `${method} ${pattern}`;
    if (pattern.startsWith("/auth/") || OPEN.includes(name) || pattern === "/live") continue; // for everybody who is signed in
    const answers = async (person) =>
      (await call(filled(pattern), { method, body: method === "GET" ? undefined : {}, as: person.token })).status;
    const [forReader, forAnalyst] = [await answers(reader), await answers(analyst)];

    if (name === "POST /reports/") {
      assert.deepEqual([forReader, forAnalyst], [401, 401]); // reports come from the pipeline, not from people
      continue;
    }
    const adminOnly = /^\/accounts/.test(pattern) || name === "DELETE /imports/:source";
    assert.equal(forReader === 403, method !== "GET" || adminOnly, `${name} answers a reader with ${forReader}`);
    assert.equal(forAnalyst === 403, adminOnly, `${name} answers an analyst with ${forAnalyst}`);
    if (forReader === 403) refused += 1;
  }
  assert.ok(refused >= 14, `${refused} refused`);
});

test("reading changes nothing, and shows nobody's secrets", async () => {
  await server.ingest(sample());
  const reader = await join("rea", "reader");
  const analyst = await join("ana", "analyst");
  const elsewhere = await signIn("ana", GOOD, {}, { "User-Agent": "the old laptop" });
  assert.equal(elsewhere.status, 200);
  await call("/incidents/1/investigation", { method: "POST", as: analyst.token });
  await call("/accounts", { method: "POST", as: await admin(), body: { username: "lee", name: "lee", role: "reader" } });

  const { rows: tables } = await db.query("SELECT tablename AS name FROM pg_tables WHERE schemaname = 'public' ORDER BY 1");
  const contents = async () => {
    const sums = {};
    for (const { name } of tables) {
      const { rows } = await db.query(`SELECT md5(string_agg(t::text, '|' ORDER BY t::text)) AS sum FROM ${name} t`);
      sums[name] = rows[0].sum;
    }
    return sums;
  };
  const { rows: stored } = await db.query(`
    SELECT password AS secret FROM accounts UNION SELECT link_hash FROM accounts UNION SELECT token_hash FROM sessions`);
  const secrets = [...stored.map((r) => r.secret).filter(Boolean), config.ingestToken, config.auth.secret, config.db.password,
    "the old laptop"]; // where a colleague is signed in is for admins
  assert.ok(secrets.length > 8, `${secrets.length} secrets`);

  const before = await contents();
  let opened = 0;
  for (const [method, pattern] of routes()) {
    if (method !== "GET" || pattern === "/live" || /^\/accounts/.test(pattern)) continue;
    const { status, body } = await call(filled(pattern), { as: reader.token });
    assert.equal(status, 200, `${pattern} answers with ${status}`);
    const text = typeof body === "string" ? body : JSON.stringify(body);
    for (const secret of secrets) assert.ok(!text.includes(secret), `${pattern} shows ${secret}`);
    opened += 1;
  }
  assert.ok(opened > 25, `${opened} opened`);
  assert.deepEqual(await contents(), before);
});

test("a changed role and a disabled account count at once", async () => {
  await server.ingest(sample());
  const as = await admin();
  const { id, token } = await join("ana", "analyst");
  const note = () => call("/incidents/1/notes", { method: "POST", as: token, body: { body: "looking at it" } });
  assert.equal((await note()).status, 201);
  await call(`/accounts/${id}`, { method: "PATCH", as, body: { role: "reader" } });
  assert.equal((await note()).status, 403);
  assert.equal((await call("/incidents", { as: token })).status, 200);

  const live = await fetch(`${base}/live`, { headers: { Authorization: `Bearer ${token}` } });
  const reader = live.body.getReader();
  await reader.read();
  await call(`/accounts/${id}`, { method: "PATCH", as, body: { disabled: true } });
  assert.equal((await reader.read()).done, true); // what they had open is closed
  assert.equal((await call("/incidents", { as: token })).status, 401);
  assert.equal((await signIn("ana", GOOD)).status, 403);
  assert.equal((await signIn("ana", "something wrong")).status, 401); // only its owner learns why

  await call(`/accounts/${id}`, { method: "PATCH", as, body: { disabled: false } });
  assert.equal((await call("/incidents", { as: token })).status, 401); // an old session does not come back
  assert.equal((await signIn("ana", GOOD)).status, 200);
});

test("there is always an admin left", async () => {
  const { id, token } = await join("ada", "admin");
  const operator = (await call("/accounts", { as: token })).body.find((a) => a.from_environment);
  for (const target of [id, operator.id]) {
    assert.equal((await call(`/accounts/${target}`, { method: "PATCH", as: token, body: { role: "reader" } })).status, 409);
    assert.equal((await call(`/accounts/${target}`, { method: "PATCH", as: token, body: { disabled: true } })).status, 409);
    assert.equal((await call(`/accounts/${target}/link`, { method: "POST", as: token })).status, 409);
  }
  assert.equal((await call("/accounts/9999", { method: "PATCH", as: token, body: { role: "reader" } })).status, 404);
});

test("sessions can be listed and ended", async () => {
  const sara = await join("sara", "analyst");
  const second = (await signIn("sara", GOOD, {}, { "User-Agent": "the laptop" })).body.token;
  const { body: list } = await call("/auth/sessions", { as: sara.token });
  assert.equal(list.length, 2);
  assert.deepEqual(list.map((s) => s.current).sort(), [false, true]);
  const laptop = list.find((s) => s.agent === "the laptop");
  assert.equal(laptop.address, "127.0.0.1");
  assert.ok(!JSON.stringify(list).includes("hash"));

  // nobody ends a session of somebody else this way
  const lee = await join("lee", "reader");
  assert.equal((await call(`/auth/sessions/${laptop.id}`, { method: "DELETE", as: lee.token })).status, 404);
  assert.equal((await call(`/auth/sessions/${laptop.id}`, { method: "DELETE", as: sara.token })).status, 200);
  assert.equal((await call("/incidents", { as: second })).status, 401);
  assert.equal((await call("/incidents", { as: sara.token })).status, 200);

  // a new password ends all the others
  const third = (await signIn("sara", GOOD)).body.token;
  const changed = await call("/auth/password", { method: "POST", as: sara.token, body: { current: GOOD, password: "another long sentence" } });
  assert.equal(changed.status, 200);
  assert.equal((await call("/incidents", { as: third })).status, 401);
  assert.equal((await signIn("sara", GOOD)).status, 401);

  const as = await admin();
  assert.equal((await call(`/accounts/${sara.id}/sessions`, { as })).body.length, 1);
  assert.equal((await call(`/accounts/${sara.id}/sessions`, { method: "DELETE", as })).body.ended, 1);
  assert.equal((await call("/auth/me", { as: sara.token })).status, 401);

  assert.equal((await call("/auth/logout", { method: "POST", as })).status, 200);
  assert.equal((await call("/auth/me", { as })).status, 401); // the token is worth nothing after signing out
});

test("sessions end by themselves", async () => {
  const { token } = await join("sara", "analyst");
  await db.query("UPDATE sessions SET expires_at = NOW() - interval '1 second'");
  assert.equal((await call("/auth/me", { as: token })).status, 401);
  await signIn("sara", GOOD);
  assert.equal((await db.query("SELECT COUNT(*)::int AS n FROM sessions")).rows[0].n, 1);
});

test("the server's settings stay in charge of their account", async () => {
  const restart = () => db.transaction(takeOverOperator);
  const sara = await join("sara", "analyst");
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
    const { status, body } = await signIn("admin", auth.password);
    assert.equal(status, 200);
    const refused = await call("/auth/password", { method: "POST", as: body.token, body: { current: auth.password, password: GOOD } });
    assert.equal(refused.status, 409);

    auth.password = ""; // sign in is off for this one, the others go on
    await restart();
    const off = await signIn("admin", "");
    assert.equal(off.status, 503);
    assert.match(off.body.error, /ADMIN_PASSWORD/);
    assert.equal((await signIn("sara", GOOD)).status, 200);

    auth.password = PASSWORD;
    await restart();
    const former = await admin();
    Object.assign(auth, { username: "Sara", password: "a new one from the settings" });
    await restart();
    assert.equal((await call("/auth/me", { as: sara.token })).status, 401);
    assert.equal((await signIn("sara", GOOD)).status, 401);
    assert.equal((await signIn("sara", auth.password)).body.user.role, "admin");
    const { rows } = await db.query("SELECT username, disabled, from_environment FROM accounts ORDER BY id");
    assert.deepEqual(rows.map((r) => Object.values(r)), [["admin", true, false], ["Sara", false, true]]);
    assert.equal((await signIn("admin", PASSWORD)).status, 403);
    await db.query("UPDATE accounts SET disabled = FALSE");
    assert.equal((await call("/auth/me", { as: former })).status, 401); // what it had open does not come back

    auth.username = "Édith";
    await restart();
    assert.equal((await signIn("Édith", auth.password)).status, 200);
  } finally {
    Object.assign(auth, was);
    await db.query("DELETE FROM accounts WHERE from_environment");
    await restart();
  }
});
