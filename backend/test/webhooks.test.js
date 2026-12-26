// what other programs are told about incidents, against a receiver on this machine
import assert from "node:assert/strict";
import crypto from "node:crypto";
import dns from "node:dns";
import { once } from "node:events";
import http from "node:http";
import { after, afterEach, before, beforeEach, mock, test } from "node:test";

import { PASSWORD, sample, start } from "./server.js";

let server, db, ingest, sendDue, token, receiver, hook;
// what arrived, what is answered to it, and what a test message has to wait for
let got = [];
let answer = 200;
let hold;

const call = (path, options = {}) => server.call(path, { as: token, ...options });

before(async () => {
  receiver = http.createServer(async (req, res) => {
    const parts = [];
    for await (const part of req) parts.push(part);
    const text = Buffer.concat(parts).toString();
    got.push({ path: req.url, headers: req.headers, text });
    if (JSON.parse(text).type === "test") await hold;
    res.writeHead(answer, answer === 302 ? { Location: "/elsewhere" } : {}).end("secrets of the inside");
  }).listen(0, "127.0.0.1");
  await once(receiver, "listening");
  hook = `http://127.0.0.1:${receiver.address().port}/hooks/s3cr3t`;

  server = await start("aegoria_test_webhooks", { AEGORIA_WEBHOOK_ALLOW: "127.0.0.1, 10.9.0.0/16", CONSOLE_URL: "https://console.example/" });
  ({ db, ingest } = server);
  ({ sendDue } = await import("../src/services/webhookService.js"));
  token = (await server.signIn("admin", PASSWORD)).body.token;
});

beforeEach(async () => {
  got = [];
  answer = 200;
  hold = undefined;
  await db.query("TRUNCATE webhooks, incident_notes, incidents, alerts, audit_logs, reports RESTART IDENTITY CASCADE");
});
afterEach(() => mock.restoreAll());

after(async () => {
  receiver.closeAllConnections();
  receiver.close();
  await server?.stop();
});

const add = async (more = {}) => {
  const { status, body } = await call("/webhooks", { method: "POST", body: { name: "chat", address: hook, ...more } });
  assert.equal(status, 201, JSON.stringify(body));
  return body;
};

// the sample, as if it had just happened. change gets its worst incident
let reports = 0;
const report = (change = () => {}) => {
  const body = { ...sample(), report_id: `r${++reports}` };
  for (const incident of body.incidents) incident.last_seen = new Date().toISOString();
  change(body.incidents[0], body);
  return body;
};
const TITLE = sample().incidents[0].title;

// everything there is happened this much longer ago
const later = (seconds) =>
  db.query(`
    UPDATE webhook_news SET created_at = created_at - interval '${seconds} seconds';
    UPDATE webhook_messages SET created_at = created_at - interval '${seconds} seconds', next_try = next_try - interval '${seconds} seconds'`);
const sent = async (seconds = 11) => {
  got = [];
  await later(seconds);
  await sendDue();
  return got.map(({ text }) => JSON.parse(text));
};
const titles = (message) => message.data.incidents.map((i) => [i.change, i.title]);

test("a new incident is told once, and signed", async () => {
  const added = await add();
  await ingest(report());
  assert.deepEqual(await sent(0), [], "it waits a moment for what follows");
  const [message, ...more] = await sent();
  assert.equal(more.length, 0);
  assert.equal(message.type, "incidents");
  const [worst] = message.data.incidents;
  assert.deepEqual([worst.change, worst.title, worst.severity, worst.url], ["new", TITLE, "critical", `https://console.example/incidents/${worst.id}`]);
  assert.ok(message.data.incidents.every((i) => ["critical", "high"].includes(i.severity)));

  // the way standardwebhooks.com says to check it
  const { headers, text, path } = got[0];
  assert.equal(path, "/hooks/s3cr3t");
  assert.match(added.signing_key, /^whsec_[A-Za-z0-9+/]{43}=$/);
  const key = Buffer.from(added.signing_key.slice(6), "base64");
  const signature = crypto.createHmac("sha256", key).update(`${headers["webhook-id"]}.${headers["webhook-timestamp"]}.${text}`).digest("base64");
  assert.equal(headers["webhook-signature"], `v1,${signature}`);
  assert.ok(Math.abs(Date.now() / 1000 - Number(headers["webhook-timestamp"])) < 5);

  // the same again, also much later
  await ingest(report());
  assert.deepEqual(await sent(3600), []);
});

test("what got worse and what goes on is told too, what somebody dismissed is not", async () => {
  await add();
  await ingest(report((worst) => { worst.severity = "high"; }));
  assert.deepEqual(titles((await sent())[0])[0], ["new", TITLE]);
  await ingest(report());
  assert.deepEqual(await sent(), [], "a minute has to pass");
  assert.deepEqual((await sent(50)).map(titles), [[["worse", TITLE]]], "but not ten, because it is critical");

  const { id } = (await call("/incidents")).body.items.find((i) => i.title === TITLE);
  const grows = (key) => report((worst, body) => {
    worst.finding_ids.push(key);
    body.findings.push({ ...body.findings[0], id: key });
  });
  await call(`/incidents/${id}/status`, { method: "PATCH", body: { status: "resolved" } });
  await ingest(grows("more"));
  assert.deepEqual((await sent(61)).map(titles), [[["reopened", TITLE]]]);
  await call(`/incidents/${id}/status`, { method: "PATCH", body: { status: "dismissed" } });
  await ingest(grows("even-more"));
  assert.deepEqual(await sent(3600), []);
});

test("what goes on after a week is told again", async () => {
  await add();
  const seen = (days) => report((worst, body) => {
    body.incidents = [{ ...worst, last_seen: new Date(Date.now() - days * 86_400_000).toISOString() }];
  });
  await ingest(seen(10));
  assert.deepEqual(await sent(3600), [], "it came out of an old log");
  await ingest(seen(0));
  assert.deepEqual((await sent()).map(titles), [[["back", TITLE]]]);
  await ingest(seen(0));
  assert.deepEqual(await sent(3600), [], "once is enough");
  await db.query("UPDATE incidents SET last_seen = last_seen - interval '8 days'");
  await ingest(seen(0));
  assert.deepEqual((await sent()).map(titles), [[["back", TITLE]]], "but it can come back another time");
});

test("it is quiet about everything else", async () => {
  await add();
  await ingest({ ...report(), source: "old-laptop" });
  await ingest(report((worst, body) => {
    body.incidents = [
      { ...worst, id: "guessing", background: true },
      { ...worst, id: "old", last_seen: "2026-01-01T00:00:00Z" },
      { ...worst, id: "minor", severity: "medium" }
    ];
  }));
  assert.deepEqual(await sent(3600), []);

  // somebody else wants to hear about the minor ones, but not what was there before
  await add({ name: "all", min_severity: "medium" });
  await ingest(report((worst, body) => {
    body.incidents = [{ ...worst, id: "minor", severity: "medium" }, { ...worst, id: "minor2", severity: "medium", title: "small" }];
  }));
  assert.deepEqual((await sent()).map(titles), [[["new", "small"]]]);
});

test("many at once are one message", async () => {
  await add();
  const crowd = (from, severity) => report((worst, body) => {
    body.incidents = Array.from({ length: 25 }, (_, i) => ({ ...worst, id: `i${from + i}`, finding_ids: [`f${from + i}`], severity, score: 50 + i }));
  });
  await ingest(crowd(0, "high"));
  const [message, ...others] = await sent();
  assert.equal(others.length, 0);
  assert.deepEqual([message.data.incidents.length, message.data.more, message.data.incidents[0].score], [10, 15, 74]);
  // and then there is a pause, however many there are
  await ingest(crowd(100, "high"));
  assert.deepEqual(await sent(300), []);
  await ingest(crowd(200, "high"));
  assert.equal((await sent(300))[0].data.more, 40);
});

test("a message that does not arrive is sent again until it does", async () => {
  const { id } = await add();
  answer = 503;
  await ingest(report());
  const [first] = await sent();
  const messageId = got[0].headers["webhook-id"];
  let [shown] = (await call("/webhooks")).body;
  assert.equal(shown.problem, "it answered with 503");
  assert.ok(shown.next_try && !shown.last_sent);

  assert.deepEqual(await sent(5), [], "not yet");
  await ingest(report((worst) => { worst.id = "another"; }));
  assert.deepEqual(await sent(6), [first], "the same one again, and nothing new before it arrives");
  assert.equal(got[0].headers["webhook-id"], messageId);
  answer = 204;
  assert.deepEqual(await sent(60), [first]);
  [shown] = (await call("/webhooks")).body;
  assert.ok(shown.problem === null && shown.next_try === null && shown.last_sent);
  assert.equal((await sent(1)).length, 1, "now the other one");

  // after two days nobody waits for it any more
  answer = 500;
  await ingest(report((worst) => { worst.id = "third"; }));
  assert.equal((await sent(61)).length, 1);
  assert.equal((await sent(3 * 86_400)).length, 1);
  assert.deepEqual(await sent(86_400), []);
  const { body: messages } = await call(`/webhooks/${id}/messages`);
  assert.deepEqual(messages.map((m) => [m.attempts, m.problem, m.next_try]), [[2, "it answered with 500", null], [1, null, null], [3, null, null]]);
});

test("nothing is sent to the inside of the network", async () => {
  const refused = async (address) => {
    const { status, body } = await call("/webhooks", { method: "POST", body: { name: "x", address } });
    assert.equal(status, 400, address);
    return body.error;
  };
  for (const address of ["https://10.0.0.1/", "https://192.168.1.1/x", "https://172.20.0.5", "https://169.254.169.254/latest/meta-data/",
    "https://100.64.1.1/", "https://0.0.0.0/", "https://[::1]/", "https://[fd00::1]/", "https://[fe80::1]/", "https://[::ffff:10.0.0.1]/",
    "https://[2002:a00:1::]/", "https://127.0.0.2/", "https://0x0a000001/", "https://167772161/", "https://10.1/"]) {
    assert.match(await refused(address), /inside a network/, address);
  }
  assert.match(await refused("http://93.184.215.14/"), /only https/);
  assert.match(await refused("https://me:pw@93.184.215.14/"), /leave the name/);
  assert.match(await refused("ftp://93.184.215.14/"), /https/);
  assert.match(await refused("not an address"), /must look like/);

  // a name can lead inside too, and it can change its mind after it was checked
  let leadsTo = [{ address: "10.0.0.1", family: 4 }, { address: "fd00::1", family: 6 }];
  const { lookup } = dns; // the database can have a name too
  mock.method(dns, "lookup", (host, options, done) =>
    host.endsWith(".example") ? setImmediate(done, null, leadsTo) : lookup(host, options, done));
  assert.match(await refused("https://inside.example/"), /inside a network/);
  leadsTo = [{ address: "93.184.215.14", family: 4 }];
  const { id } = await add({ address: "https://moves.example/" });
  leadsTo = [{ address: "192.168.0.1", family: 4 }];
  const { body } = await call(`/webhooks/${id}/test`, { method: "POST" });
  assert.equal(body.arrived, false);
  assert.equal(body.problem, "moves.example is inside a network. AEGORIA_WEBHOOK_ALLOW on the server can open it");
});

test("a test says what is wrong, without repeating what the other side said", async () => {
  const { id } = await add();
  const run = async () => (await call(`/webhooks/${id}/test`, { method: "POST" })).body;
  assert.deepEqual(await run(), { arrived: true, problem: null, links_to: "https://console.example" });
  assert.equal(JSON.parse(got[0].text).type, "test");
  answer = 302;
  got = [];
  assert.match((await run()).problem, /a redirect \(302\)/);
  assert.equal(got.length, 1, "and it does not go there");
  answer = 500;
  assert.equal((await run()).problem, "it answered with 500");
  assert.deepEqual(await sent(3600), [], "a test is not sent again");
});

test("open consoles hear that something did not arrive", async () => {
  const { id } = await add();
  const stop = new AbortController();
  const live = await fetch(`${server.base}/live`, { headers: { Authorization: `Bearer ${token}` }, signal: stop.signal });
  const reader = live.body.pipeThrough(new TextDecoderStream()).getReader();
  assert.match((await reader.read()).value, /event: hello/);
  answer = 500;
  await call(`/webhooks/${id}/test`, { method: "POST" });
  assert.match((await reader.read()).value, /event: webhooks/);
  stop.abort();
});

test("a test that was cut off does not keep the news back", { timeout: 30_000 }, async () => {
  const { id } = await add();
  let release;
  hold = new Promise((resolve) => { release = resolve; });
  const testing = call(`/webhooks/${id}/test`, { method: "POST" });
  while (!got.length) await new Promise((resolve) => setTimeout(resolve, 5));
  // this is how it stays when the api is stopped here
  const { rows } = await db.query("SELECT attempts, next_try, sent_at, problem FROM webhook_messages");
  assert.deepEqual(rows, [{ attempts: 1, next_try: null, sent_at: null, problem: null }]);
  await ingest(report());
  const [message] = await sent();
  assert.equal(message?.type, "incidents");
  release();
  assert.equal((await testing).body.arrived, true);
});

test("names from a log cannot call everybody in a chat", async () => {
  await add({ format: "chat" });
  await ingest(report((worst, body) => {
    worst.title = "login of @all <!channel> [here](https://evil.example/) & co";
    body.incidents = [worst];
  }));
  const [{ text }] = await sent();
  const [title, link] = text.split("\n");
  assert.equal(title, "login of @\u200ball &lt;!channel&gt; [here]\u200b(https:\u200b//evil.example/) &amp; co (critical)");
  assert.match(link, /^https:\/\/console\.example\/incidents\/\d+$/);
});

test("the address and the key are not shown again, and changes are in the record", async () => {
  const added = await add();
  const { id } = added;
  await call(`/webhooks/${id}`, { method: "PATCH", body: { min_severity: "critical" } });
  await call(`/webhooks/${id}/test`, { method: "POST" });
  await ingest(report());
  await call(`/webhooks/${id}`, { method: "PATCH", body: { paused: true } });
  await ingest(report((worst) => { worst.id = "while-paused"; }));
  assert.deepEqual(await sent(3600), []);
  assert.equal((await call(`/webhooks/${id}`, { method: "PATCH", body: { paused: false } })).body.paused, false);
  assert.deepEqual(await sent(3600), [], "what happened in the meantime stays untold");

  const everything = JSON.stringify([(await call("/webhooks")).body, (await call(`/webhooks/${id}/messages`)).body]);
  const { rows } = await db.query("SELECT address, signing_key FROM webhooks");
  for (const secret of ["s3cr3t", added.signing_key, added.signing_key.slice(6), rows[0].address, rows[0].signing_key]) {
    assert.ok(!everything.includes(secret));
  }
  assert.ok(!rows[0].address.includes("s3cr3t") && !Buffer.from(rows[0].address, "base64url").includes("s3cr3t"));

  assert.equal((await call(`/webhooks/${id}`, { method: "DELETE" })).status, 200);
  assert.equal((await call(`/webhooks/${id}`, { method: "DELETE" })).status, 404);
  const { host } = new URL(hook);
  const record = (await call("/record?area=webhooks&limit=6")).body.items.map((e) => [e.who, e.what]).reverse();
  assert.deepEqual(record, [
    `added chat, which tells ${host} about incidents from high on`,
    "chat now tells about incidents from critical on, before from high",
    "sent a test to chat",
    "paused chat",
    "started chat",
    `removed chat, which told ${host}`
  ].map((what) => ["admin", what]));
});

test("there is a limit, and wrong values are refused", async () => {
  for (const bad of [{ name: "" }, { name: "a\u202eb" }, { address: undefined }, { address: 7 }, { format: "xml" }, { min_severity: "low" }]) {
    assert.equal((await call("/webhooks", { method: "POST", body: { name: "chat", address: hook, ...bad } })).status, 400, JSON.stringify(bad));
  }
  for (let i = 0; i < 10; i += 1) await add({ name: `chat ${i}` });
  assert.equal((await call("/webhooks", { method: "POST", body: { name: "one more", address: hook } })).status, 409);
  assert.equal((await call("/webhooks/99/test", { method: "POST" })).status, 404);
  assert.equal((await call("/webhooks/99/messages")).status, 404);
});
