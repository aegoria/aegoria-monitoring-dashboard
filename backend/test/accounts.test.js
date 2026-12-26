import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { after, before, beforeEach, mock, test } from "node:test";

import { PASSWORD, sample, start } from "./server.js";

let server, app, base, call, config, db, signIn;
let takeOverOperator, limits, passwords, totp;

const FOREIGN = { "X-Forwarded-For": "203.0.113.66" };
const GOOD = "a kettle on the third shelf";

before(async () => {
  server = await start("aegoria_test_accounts", { TRUST_PROXY: "loopback" });
  ({ app, base, call, config, db, signIn } = server);
  await call("/health");
  ({ takeOverOperator } = await import("../src/db/operator.js"));
  limits = await import("../src/lib/attempts.js");
  passwords = await import("../src/lib/passwords.js");
  totp = await import("../src/lib/totp.js");
});

beforeEach(async () => {
  for (const limit of [limits.atAccount, limits.fromPlace, limits.codes, limits.confirmations]) limit.clear();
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
  return { id: body.account.id, token: session.body.token, device: session.body.device };
};

// what happens some minutes from now
const later = async (minutes, work) => {
  mock.timers.enable({ apis: ["Date"], now: Date.now() + minutes * 60 * 1000 + 1000 });
  try {
    return await work();
  } finally {
    mock.timers.reset();
  }
};

const recorded = async (area) =>
  (await db.query("SELECT who, address, what FROM record_entries WHERE area = $1 ORDER BY id DESC LIMIT 5", [area])).rows;

// has to be the first one: it needs an hour without failures before it
test("a flood of failures is counted, not listed", async () => {
  const { recordFailure } = await import("../src/services/recordService.js");
  await withSecondFactor(await join("sara", "analyst"));
  const entries = async () => (await db.query("SELECT COUNT(*)::int AS n FROM record_entries")).rows[0].n;
  const before = await entries();
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    for (let i = 0; i < 230; i += 1) await recordFailure({ address: "203.0.113.66" }, "failed to sign in as admin");
    assert.equal(await entries(), before + 200);
    // it hides nobody who has the right password
    await signIn("sara", GOOD, { code: "000000" }, FOREIGN);
    assert.equal((await recorded("sign in"))[0].what, "had the right password for sara but a wrong code");
    mock.timers.tick(60 * 60 * 1000);
    while ((await entries()) === before + 201);
    assert.equal((await recorded("sign in"))[0].what, "30 more failed attempts within an hour, too many to list one by one");
  } finally {
    mock.timers.reset();
  }
});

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

test("every route is described in swagger-help.yaml", async () => {
  const text = await readFile(new URL("../swagger-help.yaml", import.meta.url), "utf8");
  const described = [];
  let path;
  for (const line of text.slice(0, text.indexOf("\ncomponents:")).split(/\r?\n/)) {
    path = /^  (\/\S*):$/.exec(line)?.[1] ?? path;
    const method = /^    (get|post|patch|delete):$/.exec(line)?.[1];
    if (method) described.push(`${method.toUpperCase()} ${path}`);
  }
  const registered = routes().map(([method, pattern]) => `${method} ${pattern.replace(/:(\w+)/g, "{$1}").replace(/(.)\/$/, "$1")}`);
  assert.deepEqual(described.sort(), registered.sort());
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
    const adminOnly = /^\/(accounts|record|webhooks)/.test(pattern) || name === "DELETE /imports/:source";
    assert.equal(forReader === 403, method !== "GET" || adminOnly, `${name} answers a reader with ${forReader}`);
    assert.equal(forAnalyst === 403, adminOnly, `${name} answers an analyst with ${forAnalyst}`);
    if (forReader === 403) refused += 1;
  }
  assert.ok(refused >= 15, `${refused} refused`);
});

test("reading changes nothing, and shows nobody's secrets", async () => {
  await server.ingest(sample());
  const reader = await join("rea", "reader");
  const analyst = await join("ana", "analyst");
  const code = codeOf(await withSecondFactor(analyst), 1);
  const elsewhere = await signIn("ana", GOOD, { code }, { "X-Forwarded-For": "192.0.2.201", "User-Agent": "the old laptop" });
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
    SELECT password AS secret FROM accounts UNION SELECT link_hash FROM accounts UNION SELECT totp_secret FROM accounts
    UNION SELECT token_hash FROM sessions UNION SELECT code_hash FROM recovery_codes`);
  // the usual password of postgres is a word in the logs too, and could not be told apart from them
  const password = JSON.stringify(sample()).includes(config.db.password) ? [] : [config.db.password];
  const secrets = [...stored.map((r) => r.secret).filter(Boolean), config.ingestToken, config.auth.secret, ...password,
    "192.0.2.201", "the old laptop"]; // where a colleague signs in from is for admins
  assert.ok(secrets.length > 15, `${secrets.length} secrets`);

  const before = await contents();
  let opened = 0;
  for (const [method, pattern] of routes()) {
    if (method !== "GET" || pattern === "/live" || /^\/(accounts|record|webhooks)/.test(pattern)) continue;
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

test("a stranger cannot lock a colleague out", async () => {
  const sara = await join("sara", "analyst");
  const fail = (headers, times) => Promise.all(Array.from({ length: times }, () => signIn("sara", "a wrong guess", {}, headers)));

  // from somewhere else, as often as they like
  const guesses = await fail(FOREIGN, 12);
  assert.equal(guesses.filter((g) => g.status === 401).length, 5);
  assert.equal(guesses.filter((g) => g.status === 429).length, 7);
  assert.ok(Number(guesses.find((g) => g.status === 429).headers.get("retry-after")) > 800);
  assert.equal((await signIn("sara", GOOD, {}, FOREIGN)).status, 429); // not even the right password from there
  assert.equal((await signIn("sara", GOOD)).status, 200);

  // from the very same address, such as the next desk. the browser sara used before is told apart from theirs
  await fail({}, 6);
  assert.equal((await signIn("sara", GOOD)).status, 429);
  assert.equal((await signIn("sara", GOOD, { device: sara.device })).status, 200);

  // that is no way around the limit: her own browser has its own, and nobody can make one up
  await Promise.all(Array.from({ length: 6 }, () => signIn("sara", "a wrong guess", { device: sara.device })));
  assert.equal((await signIn("sara", GOOD, { device: sara.device })).status, 429);
  assert.equal((await signIn("sara", GOOD, { device: `${sara.device}.x` })).status, 429);
  assert.equal((await signIn("sara", GOOD, { device: "made.up" })).status, 429);
});

test("after a quarter of an hour the count starts again", async () => {
  await join("sara", "analyst");
  for (let i = 0; i < 6; i += 1) await signIn("sara", "a wrong guess");
  assert.equal((await signIn("sara", GOOD)).status, 429);
  assert.equal((await later(15, () => signIn("sara", GOOD))).status, 200);
});

test("one place cannot go through all the names", async () => {
  const names = Array.from({ length: 30 }, (_, i) => signIn(`user${i}`, "Winter2026!", {}, FOREIGN));
  const tried = (await Promise.all(names)).filter((a) => a.status === 401);
  assert.equal(tried.length, 20);
  assert.equal((await signIn("admin", PASSWORD)).status, 200);
});

test("an address is only taken from a proxy that was named", async () => {
  app.set("trust proxy", false);
  try {
    for (let i = 0; i < 5; i += 1) await signIn("admin", "a wrong guess", {}, { "X-Forwarded-For": `203.0.113.${i}` });
    assert.equal((await signIn("admin", PASSWORD, {}, { "X-Forwarded-For": "203.0.113.99" })).status, 429);
  } finally {
    app.set("trust proxy", config.trustProxy);
  }
  assert.equal((await recorded("sign in"))[0].address, "127.0.0.1");
});

test("a whole ipv6 network counts as one place", () => {
  assert.equal(limits.network("::ffff:203.0.113.9"), "203.0.113.9");
  assert.equal(limits.network("2001:db8:1:2:aaaa::1"), limits.network("2001:0db8:1:2::ffff"));
  assert.notEqual(limits.network("2001:db8:1:2::1"), limits.network("2001:db8:1:3::1"));
  assert.equal(limits.network("::1"), limits.network("0:0:0:0:0:0:0:1"));
  assert.equal(limits.network("fe80::1%eth0"), "fe80:0:0:0::/64");
});

test("codes are the ones rfc 6238 expects", () => {
  const secret = Buffer.from("12345678901234567890");
  for (const [seconds, code] of [[59, "287082"], [1111111109, "081804"], [1234567890, "005924"], [2000000000, "279037"], [20000000000, "353130"]]) {
    assert.equal(totp.codeAt(secret, Math.floor(seconds / 30)), code);
    assert.equal(totp.stepOf(secret, code, seconds * 1000 + 30_000), Math.floor(seconds / 30));
    assert.equal(totp.stepOf(secret, code, seconds * 1000 + 90_000), undefined);
  }
  assert.equal(totp.base32(secret), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
});

const fromBase32 = (text) => {
  const bits = [...text].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  return Buffer.from(bits.match(/.{8}/g).map((b) => Number.parseInt(b, 2)));
};
const codeOf = (secret, shift = 0) => totp.codeAt(fromBase32(secret), Math.floor(Date.now() / 30_000) + shift);
// spends the code of this half minute, so the next one to use is codeOf(secret, 1)
const withSecondFactor = async (person) => {
  const { body } = await call("/auth/second-factor", { method: "POST", as: person.token, body: { password: GOOD } });
  const confirmed = await call("/auth/second-factor/confirm", { method: "POST", as: person.token, body: { code: codeOf(body.secret) } });
  assert.equal(confirmed.status, 200);
  person.device = confirmed.body.device;
  return body.secret;
};

test("a second factor is asked for, and no code works twice", async () => {
  const sara = await join("sara", "analyst");
  const setup = (path, body) => call(`/auth/second-factor${path}`, { method: "POST", as: sara.token, body });
  assert.equal((await setup("/confirm", { code: "123456" })).status, 409);
  assert.equal((await setup("", { password: "not hers" })).status, 403);
  const { body: started } = await setup("", { password: GOOD });
  assert.match(started.uri, /^otpauth:\/\/totp\/aegoria%3Asara\?secret=[A-Z2-7]{32}&issuer=aegoria$/);
  assert.equal((await signIn("sara", GOOD)).status, 200); // not on before a first code
  assert.equal((await setup("/confirm", { code: "000000" })).status, 403);
  const first = codeOf(started.secret, -1);
  const { body: on } = await setup("/confirm", { code: first });
  assert.equal(on.recovery_codes.length, 8);
  assert.equal((await setup("", { password: GOOD })).status, 409);

  const without = await signIn("sara", GOOD);
  assert.deepEqual([without.status, without.body.needs, without.body.token], [401, "code", undefined]);
  assert.equal((await signIn("sara", "a wrong guess", { code: codeOf(started.secret) })).body.needs, undefined);
  assert.equal((await signIn("sara", GOOD, { code: first })).status, 401);
  const code = codeOf(started.secret);
  const both = await Promise.all([signIn("sara", GOOD, { code }), signIn("sara", GOOD, { code: ` ${code.slice(0, 3)} ${code.slice(3)} ` })]);
  assert.deepEqual(both.map((b) => b.status).sort(), [200, 401]);
  assert.equal(both.find((b) => b.status === 200).body.user.second_factor, true);

  const [recovery] = on.recovery_codes;
  assert.equal((await signIn("sara", GOOD, { code: recovery.toUpperCase().replaceAll("-", " ") })).status, 200);
  assert.equal((await signIn("sara", GOOD, { code: recovery })).status, 401);
  assert.match((await recorded("sign in")).find((r) => r.who === "sara").what, /recovery code, 7 left/);

  const stored = (await db.query("SELECT totp_secret FROM accounts WHERE id = $1", [sara.id])).rows[0].totp_secret;
  assert.ok(!stored.includes(started.secret));

  assert.equal((await setup("/remove", { password: "not hers" })).status, 403);
  assert.equal((await setup("/remove", { password: GOOD })).status, 200);
  assert.equal((await signIn("sara", GOOD)).status, 200);
});

test("codes cannot be guessed, and the browser she knows still gets in", async () => {
  const sara = await join("sara", "analyst");
  const secret = await withSecondFactor(sara);
  // somebody who has her password, from many places at once
  const guess = (i) => signIn("sara", GOOD, { code: "000000" }, { "X-Forwarded-For": `198.51.100.${i}` });
  const answers = await Promise.all(Array.from({ length: 15 }, (_, i) => guess(i)));
  const refused = answers.filter((a) => a.status === 429);
  assert.equal(answers.filter((a) => a.status === 401).length, 10);
  assert.equal(refused.length, 5);
  assert.match(refused[0].body.error, /try again in 6 hours/);
  assert.equal((await signIn("sara", GOOD, { code: codeOf(secret, 1), device: sara.device })).status, 200);
  assert.match((await recorded("sign in"))[1].what, /had the right password for sara but a wrong code/);

  // ten in a quarter of an hour would be a thousand a day
  assert.equal((await later(16, () => guess(20))).status, 429);
  assert.equal((await later(6 * 60, () => guess(21))).status, 401);
});

test("browsers from before the second factor have to earn it again", async () => {
  const sara = await join("sara", "analyst");
  // somebody who has the password can sign in as often as they like while that is enough, and be known each time
  const from = (i) => ({ "X-Forwarded-For": `198.51.100.${i}` });
  const collected = await Promise.all([1, 2, 3, 4].map((i) => signIn("sara", GOOD, {}, from(i))));
  const secret = await withSecondFactor(sara);
  const guesses = collected.flatMap(({ body: { device } }, i) => [1, 2, 3, 4].map(() => signIn("sara", GOOD, { code: "000000", device }, from(i))));
  const answers = (await Promise.all(guesses)).map((a) => a.status);
  assert.equal(answers.filter((s) => s === 401).length, 10);
  assert.equal(answers.filter((s) => s === 429).length, 6);
  // the one it was turned on with has done that
  assert.equal((await signIn("sara", GOOD, { code: codeOf(secret, 1), device: sara.device })).status, 200);
});

test("a right password without a right code is told to its owner and to admins", async () => {
  const [sara, lee, as] = [await join("sara", "analyst"), await join("lee", "analyst"), await admin()];
  const secret = await withSecondFactor(sara);
  const told = async (token) => (await call("/auth/stopped", { as: token })).body.map((s) => [s.username, s.address, s.wrong_codes]);
  const kept = async () => (await db.query("SELECT COUNT(*)::int AS n FROM stopped_sign_ins")).rows[0].n;
  const wrong = (headers) => signIn("sara", GOOD, { code: "000000" }, headers);

  // a typo is not worth a word
  await wrong();
  assert.deepEqual(await told(as), []);
  assert.equal((await signIn("sara", GOOD, { code: codeOf(secret, 1) })).status, 200);
  assert.equal(await kept(), 0);

  for (let i = 0; i < 3; i += 1) await wrong(FOREIGN);
  assert.deepEqual(await told(sara.token), [["sara", "203.0.113.66", 3]]);
  assert.deepEqual(await told(as), [["sara", "203.0.113.66", 3]]);
  assert.deepEqual(await told(lee.token), []);
  // sara signing in there herself does not wipe it away, it could be somebody at the next desk
  assert.equal((await later(16, () => signIn("sara", GOOD, { code: codeOf(secret) }, FOREIGN))).status, 200);
  assert.equal((await told(as)).length, 1);

  const claim = (token) => call("/auth/stopped/203.0.113.66", { method: "DELETE", as: token });
  assert.equal((await claim(lee.token)).status, 404);
  assert.equal((await claim(as)).status, 404);
  assert.equal((await claim(sara.token)).status, 200);
  assert.deepEqual(await told(as), []);
  assert.match((await recorded("sign in"))[0].what, /^said it was them .* at 203\.0\.113\.66$/);

  // most people with a stolen password give up when they are asked for a code. sara gets ten minutes to find her phone
  assert.equal((await signIn("sara", GOOD, {}, FOREIGN)).body.needs, "code");
  assert.deepEqual(await told(as), []);
  await db.query("UPDATE stopped_sign_ins SET first_at = first_at - interval '10 minutes'");
  assert.deepEqual(await told(as), [["sara", "203.0.113.66", 0]]);
  assert.equal((await signIn("sara", GOOD, { device: sara.device })).body.needs, "code");
  assert.equal(await kept(), 1); // her own browser is no surprise

  for (let i = 0; i < 25; i += 1) await signIn("sara", GOOD, {}, { "X-Forwarded-For": `198.51.100.${i}` });
  assert.equal(await kept(), 20);
});

test("a new password settles it", async () => {
  const sara = await join("sara", "analyst");
  const secret = await withSecondFactor(sara);
  const as = await admin();
  for (let i = 0; i < 11; i += 1) await signIn("sara", GOOD, { code: "000000" }, { "X-Forwarded-For": `198.51.100.${i % 5}` });
  assert.equal((await signIn("sara", GOOD, { code: codeOf(secret, 1) })).status, 429); // from a new browser she has to wait too

  const { body } = await call(`/accounts/${sara.id}/link`, { method: "POST", as });
  const fresh = "another long sentence";
  await call("/auth/link", { method: "POST", body: { token: body.link.token, password: fresh } });
  assert.deepEqual((await call("/auth/stopped", { as })).body, []);
  const back = await signIn("sara", fresh, { code: codeOf(secret, 1) });
  assert.equal(back.status, 200);

  await signIn("sara", fresh, {}, FOREIGN);
  const changed = await call("/auth/password", { method: "POST", as: back.body.token, body: { current: fresh, password: GOOD } });
  assert.equal((await db.query("SELECT COUNT(*)::int AS n FROM stopped_sign_ins")).rows[0].n, 0);
  // the browser it was changed in stays a known one, the ones from before do not
  for (let i = 0; i < 5; i += 1) await signIn("sara", "a wrong guess");
  assert.equal((await signIn("sara", GOOD, { device: back.body.device })).status, 429);
  assert.equal((await signIn("sara", GOOD, { device: changed.body.device })).body.needs, "code");
});

test("an admin helps somebody who lost their phone", async () => {
  const sara = await join("sara", "analyst");
  await withSecondFactor(sara);
  const as = await admin();
  assert.equal((await call("/accounts", { as })).body.find((a) => a.id === sara.id).second_factor, true);
  assert.equal((await call(`/accounts/${sara.id}/second-factor`, { method: "DELETE", as })).status, 200);
  assert.equal((await signIn("sara", GOOD)).status, 200);
  assert.deepEqual((await recorded("accounts"))[0], { who: "admin", address: "127.0.0.1", what: "removed the second factor of sara" });
});

test("no second factor on a server that would forget its key", async () => {
  const { token } = await join("sara", "analyst");
  config.auth.secretIsTemporary = true;
  try {
    const refused = await call("/auth/second-factor", { method: "POST", as: token, body: { password: GOOD } });
    assert.equal(refused.status, 409);
    assert.match(refused.body.error, /AUTH_SECRET/);
  } finally {
    config.auth.secretIsTemporary = false;
  }
});

test("a session that was left open does not reveal the password", async () => {
  const { token } = await join("sara", "analyst");
  const change = (current) => call("/auth/password", { method: "POST", as: token, body: { current, password: "another long sentence" } });
  const guesses = await Promise.all(Array.from({ length: 9 }, (_, i) => change(`guess number ${i}`)));
  assert.equal(guesses.filter((g) => g.status === 403).length, 5);
  assert.equal(guesses.filter((g) => g.status === 429).length, 4);
  assert.equal((await change(GOOD)).status, 429);
  assert.match((await recorded("accounts"))[0].what, /wrong password/);
});

test("sessions can be listed and ended", async () => {
  const sara = await join("sara", "analyst");
  const second = (await signIn("sara", GOOD, {}, { "User-Agent": "the laptop", ...FOREIGN })).body.token;
  const { body: list } = await call("/auth/sessions", { as: sara.token });
  assert.equal(list.length, 2);
  assert.deepEqual(list.map((s) => s.current).sort(), [false, true]);
  const laptop = list.find((s) => s.agent === "the laptop");
  assert.equal(laptop.address, "203.0.113.66");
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

test("whatever changes something is in the record, with who did it", async () => {
  const boss = await admin();
  const before = (await call("/record?limit=1", { as: boss })).body.items[0].id;
  await server.ingest(sample());
  await server.ingest({ ...sample(), report_id: "imported", source: "old-laptop" });
  const sara = await join("sara", "analyst");
  const as = sara.token;
  const active = (await call("/incidents?status=active", { as })).body.items[0].id;
  const alert = (await call("/alerts?status=open", { as })).body.items[0].id;
  await call(`/alerts/${alert}/status`, { method: "PATCH", as, body: { status: "acknowledged" } });
  await call(`/incidents/${active}/investigation`, { method: "POST", as });
  await call(`/incidents/${active}/notes`, { method: "POST", as, body: { body: "asked the owner" } });
  const steps = (await call(`/incidents/${active}/steps`, { method: "POST", as, body: { title: "call the bank" } })).body.steps;
  await call(`/incidents/${active}/steps/${steps[0].id}`, { method: "PATCH", as, body: { done: true } });
  await call(`/incidents/${active}/verdict`, { method: "POST", as, body: { verdict: "false_alarm", summary: "a typo" } });
  await call(`/incidents/${active}/status`, { method: "PATCH", as, body: { status: "open" } });
  await call("/imports/old-laptop", { method: "DELETE", as: boss });

  const { body } = await call("/record?limit=50", { as: boss });
  const told = body.items
    .filter((e) => e.id > before && ["incidents", "alerts", "imports"].includes(e.area))
    .reverse()
    .map((e) => [e.who, e.address, e.what]);
  assert.deepEqual(told, [
    [`set alert ${alert} from open to acknowledged`],
    [`took incident ${active} to investigate it`],
    [`noted on incident ${active}: asked the owner`],
    [`added a step to incident ${active}: call the bank`],
    [`ticked a step of incident ${active}: ${steps[0].title}`],
    [`closed incident ${active} as false alarm: a typo`],
    [`set incident ${active} from dismissed to open`]
  ].map(([what]) => ["sara", "127.0.0.1", what]).concat([["admin", "127.0.0.1", told.at(-1)[2]]]));
  assert.match(told.at(-1)[2], /^removed the import old-laptop: \d+ incidents, 1 reports$/);

  // what did not happen is not in there
  const { total } = body;
  assert.equal((await call("/incidents/9999/notes", { method: "POST", as, body: { body: "hello" } })).status, 404);
  await call(`/alerts/${alert}/status`, { method: "PATCH", as, body: { status: "acknowledged" } });
  assert.equal((await call("/record", { as: boss })).body.total, total + (await db.query("SELECT 1 FROM alerts WHERE id = $1 AND status <> 'resolved'", [alert])).rowCount);
  assert.equal((await call("/record?area=imports&q=OLD-lap", { as: boss })).body.total, 1);
});

test("the record cannot be changed, and it shows when somebody does it anyway", async () => {
  const sara = await join("sara", "analyst");
  await server.ingest(sample());
  // written at the same time, still one after the other
  await Promise.all(Array.from({ length: 20 }, (_, i) => call("/incidents/1/notes", { method: "POST", as: sara.token, body: { body: `note ${i}` } })));
  const as = await admin();
  const good = (await call("/record/check", { as })).body;
  assert.equal(good.broken_at, null);
  assert.equal(good.entries, (await db.query("SELECT MAX(id)::int AS n FROM record_entries")).rows[0].n);

  for (const method of ["POST", "PATCH", "DELETE"]) {
    for (const path of ["/record", `/record/${good.entries}`]) assert.equal((await call(path, { method, as, body: {} })).status, 404);
  }
  for (const sql of ["UPDATE record_entries SET who = 'lee'", "DELETE FROM record_entries", "TRUNCATE record_entries"]) {
    await assert.rejects(db.query(sql), /cannot be changed or removed/);
  }

  // with the database password the triggers can be switched off. the seals do not fit any more then
  const client = await db.transaction(async (c) => {
    const behindItsBack = async (sql) => {
      await c.query("SAVEPOINT s");
      await c.query("ALTER TABLE record_entries DISABLE TRIGGER USER");
      await c.query(sql);
      const { rows } = await c.query(`
        SELECT MIN(id) FILTER (WHERE NOT fits)::int AS broken_at FROM (
          SELECT id, id = COALESCE(LAG(id) OVER w, 0) + 1 AND seal = record_seal(LAG(seal) OVER w, id, at, who, address, area, what) AS fits
          FROM record_entries WINDOW w AS (ORDER BY id)) e`);
      await c.query("ROLLBACK TO SAVEPOINT s");
      return rows[0].broken_at;
    };
    return [await behindItsBack("UPDATE record_entries SET who = 'lee' WHERE id = 5"), await behindItsBack("DELETE FROM record_entries WHERE id = 7")];
  });
  assert.deepEqual(client, [5, 8]);

  // a seal that was noted elsewhere is found again, one of an entry that is gone is not
  assert.equal((await call(`/record/check?seal=${good.seal}`, { as })).body.noted_at, good.entries);
  assert.equal((await call(`/record/check?seal=${"0".repeat(64)}`, { as })).body.noted_at, null);
  assert.equal((await call("/record/check?seal=nonsense", { as })).status, 400);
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
