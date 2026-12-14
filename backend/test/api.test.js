// runs against a real postgres, in a database of its own that is dropped and created again here.
// DB_HOST, DB_PORT, DB_USER and DB_PASSWORD say where, DB_NAME is ignored
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import http from "node:http";
import { after, before, beforeEach, test } from "node:test";
import pg from "pg";

const DATABASE = "aegoria_test";
Object.assign(process.env, {
  DB_NAME: DATABASE,
  ADMIN_PASSWORD: "correct horse",
  AUTH_SECRET: "s".repeat(40),
  AEGORIA_INGEST_TOKEN: "t".repeat(20),
  AEGORIA_RUST_URL: "http://127.0.0.1:9",
  AEGORIA_AI_URL: "http://127.0.0.1:9"
});

const { default: config } = await import("../src/config.js");
const fixture = JSON.parse(await readFile(new URL("fixtures/report.json", import.meta.url), "utf8"));
const sample = () => structuredClone(fixture);

let api, db, base, token;

const call = async (path, { method = "GET", body, headers = {}, as = token } = {}) => {
  const response = await fetch(base + path, {
    method,
    headers: { ...(as && { Authorization: `Bearer ${as}` }), ...(body !== undefined && { "Content-Type": "application/json" }), ...headers },
    body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body)
  });
  return { status: response.status, body: await response.json() };
};
const ingest = (report, key = "t".repeat(20)) =>
  call("/reports", { method: "POST", body: report, headers: { "X-Aegoria-Token": key }, as: null });

before(async () => {
  const admin = new pg.Client({ ...config.db, database: "postgres" });
  await admin.connect();
  await admin.query(`DROP DATABASE IF EXISTS ${DATABASE}`);
  await admin.end();
  const { default: app } = await import("../src/app.js");
  ({ default: db } = await import("../src/db/db.js"));
  api = http.createServer(app).listen(0, "127.0.0.1");
  await new Promise((done) => api.once("listening", done));
  base = `http://127.0.0.1:${api.address().port}`;
  token = (await call("/auth/login", { method: "POST", body: { username: "admin", password: "correct horse" } })).body.token;
});

beforeEach(() => db.query("TRUNCATE incident_notes, incidents, alerts, audit_logs, reports RESTART IDENTITY CASCADE"));

after(async () => {
  api?.closeAllConnections();
  api?.close();
  await db?.end();
});

test("everything but health and sign in needs a session", async () => {
  for (const path of ["/incidents", "/alerts", "/logs", "/devices", "/reports", "/reports/1", "/dashboard/summary", "/attack", "/search?q=a", "/system", "/live"]) {
    assert.equal((await call(path, { as: null })).status, 401, path);
    assert.equal((await call(path, { as: `${token}x` })).status, 401, path);
  }
  assert.equal((await call("/health", { as: null })).status, 200);
});

test("ingest needs the token, and checks it before reading the body", async () => {
  assert.equal((await ingest(sample(), "wrong")).status, 401);
  assert.equal((await ingest("{not json", "wrong")).status, 401);
  assert.equal((await ingest("{not json")).status, 400);
});

test("a report becomes events, incidents and linked alerts", async () => {
  const report = sample();
  const result = await ingest(report);
  assert.equal(result.status, 201);
  assert.equal(result.body.logs_ingested, report.attack_timeline.events.length);
  assert.equal(result.body.incidents, report.incidents.length);
  assert.equal(result.body.alerts_ingested, report.ai_analysis.alerts.length);

  const { body: list } = await call("/incidents?status=active");
  assert.equal(list.total, report.incidents.length);
  assert.equal(list.items[0].title, report.incidents[0].title);

  const { body: incident } = await call(`/incidents/${list.items[0].id}`);
  assert.equal(incident.findings.length, report.incidents[0].finding_ids.length);
  assert.equal(incident.alerts.length, incident.findings.length);
  assert.ok(incident.events.length >= 30);
  assert.ok(incident.recommendations.length && incident.tactics.length);
  assert.ok(incident.ai.model_agrees);

  const { body: alerts } = await call("/alerts?severity=critical");
  assert.ok(alerts.items.every((a) => a.incident_id && a.device_id && a.analysis.source === "ENGINE"));
});

test("sending a report again stores nothing twice", async () => {
  await ingest(sample());
  const again = sample();
  again.report_id = "another-scan-of-the-same-file";
  const result = await ingest(again);
  assert.equal(result.status, 201);
  assert.equal(result.body.logs_ingested, 0);
  assert.equal(result.body.alerts_ingested, 0);
  assert.equal((await call("/incidents")).body.total, fixture.incidents.length);
  // and the second report still shows its events and alerts
  assert.equal((await call(`/logs?report_id=${result.body.id}`)).body.total, fixture.attack_timeline.events.length);
  assert.equal((await call(`/alerts?report_id=${result.body.id}`)).body.total, fixture.ai_analysis.alerts.length);
});

test("a live report is updated in place and never goes back", async () => {
  const live = { ...sample(), mode: "stream", status: "live", revision: 2 };
  const first = await ingest(live);
  assert.equal(first.status, 201);
  const newer = await ingest({ ...live, revision: 3, risk_score: 42 });
  assert.equal(newer.status, 200);
  assert.equal(newer.body.id, first.body.id);
  const late = await ingest({ ...live, revision: 1, risk_score: 1 });
  assert.equal(late.body.stored, false);
  assert.equal((await call(`/reports/${first.body.id}`)).body.risk_score, 42);
  assert.equal((await call("/reports")).body.total, 1);
});

test("working on an incident leaves a trail and closes its alerts", async () => {
  await ingest(sample());
  const id = (await call("/incidents")).body.items[0].id;
  await call(`/incidents/${id}/status`, { method: "PATCH", body: { status: "investigating" } });
  const noted = await call(`/incidents/${id}/notes`, { method: "POST", body: { body: " reset the backup account " } });
  assert.equal(noted.status, 201);
  const { body: done } = await call(`/incidents/${id}/status`, { method: "PATCH", body: { status: "resolved" } });
  assert.deepEqual(done.notes.map((n) => [n.kind, n.body]), [
    ["status", "open to investigating"], ["note", "reset the backup account"], ["status", "investigating to resolved"]
  ]);
  assert.ok(done.alerts.every((a) => a.status === "resolved"));

  // the same attack again changes nothing, a new step in it does
  await ingest({ ...sample(), report_id: "second" });
  assert.equal((await call(`/incidents/${id}`)).body.status, "resolved");
  const grown = { ...sample(), report_id: "third" };
  grown.incidents[0].finding_ids.push("new-finding");
  grown.findings.push({ ...grown.findings[0], id: "new-finding" });
  await ingest(grown);
  assert.equal((await call(`/incidents/${id}`)).body.status, "open");
});

test("incidents that merge leave one behind", async () => {
  const report = sample();
  await ingest(report);
  const merged = { ...sample(), report_id: "merged" };
  const [first, second] = merged.incidents;
  first.finding_ids.push(...second.finding_ids);
  merged.incidents.splice(1, 1);
  await ingest(merged);
  const { body } = await call("/incidents");
  assert.equal(body.total, report.incidents.length - 1);
  assert.equal((await call("/alerts?q=nc ran")).body.items[0].incident_title, first.title);
});

test("hostile text in a report cannot break anything", async () => {
  const report = sample();
  report.attack_timeline.events[0].description = "zero \0 byte \ud800 '; DROP TABLE alerts; --";
  report.incidents[0].title = `<script>alert(1)</script>${"x".repeat(5000)}`;
  report.findings[0].count = "many";
  report.incidents[0].score = -5;
  report.ai_analysis.alerts.push(null, 7, { alert_id: {}, techniques: "T1", final_score: "x" });
  assert.equal((await ingest(report)).status, 201);
  assert.equal((await call("/attack")).status, 200);
  assert.equal((await call("/alerts")).status, 200);
});

test("bad reports are refused with a reason", async () => {
  for (const bad of [[], { report_name: "" }, { report_name: "a", risk_score: 101 }, { report_name: "a", incidents: {} },
    { report_name: "a", attack_timeline: { events: "x" } }]) {
    const { status, body } = await ingest(bad);
    assert.equal(status, 400);
    assert.ok(body.error);
  }
  // the shape older pipelines send
  assert.equal((await ingest({ report_name: "old", attack_timeline: { events: [{ description: "x" }] } })).status, 201);
});

test("bad queries are refused, not run", async () => {
  for (const path of ["/incidents?status=x", "/incidents?limit=0", "/incidents/abc", "/alerts?severity=x", "/logs?from=never"]) {
    assert.equal((await call(path)).status, 400, path);
  }
  assert.equal((await call("/incidents/999")).status, 404);
  assert.equal((await call("/incidents/999/notes", { method: "POST", body: { body: "x" } })).status, 404);
  assert.equal((await call("/incidents/999/notes", { method: "POST", body: {} })).status, 400);
});

test("summary, matrix, search and devices agree with the report", async () => {
  await ingest(sample());
  const { body: summary } = await call("/dashboard/summary");
  assert.equal(summary.active_incidents, fixture.incidents.length);
  assert.equal(summary.risk_trend.length, 1);
  const { body: techniques } = await call("/attack");
  assert.deepEqual(new Set(techniques.map((t) => t.technique)), new Set(fixture.findings.map((f) => f.technique)));
  const { body: devices } = await call("/devices");
  assert.ok(devices.find((d) => d.id === "web-prod-01").active_incidents === 1);
  const { body: hits } = await call("/search?q=web-prod");
  assert.ok(hits.some((h) => h.kind === "incident") && hits.some((h) => h.kind === "device"));
  assert.equal((await call("/incidents?technique=T1110")).body.total, 4);
  assert.equal((await call("/incidents?device=WIN-WS12")).body.total, 1);
});

test("the system page survives the other services being down", async () => {
  const { status, body } = await call("/system");
  assert.equal(status, 200);
  assert.deepEqual([body.database.up, body.engine.up, body.ai.up], [true, false, false]);
});

test("open consoles hear about new reports", async () => {
  const stop = new AbortController();
  const stream = await fetch(`${base}/live`, { headers: { Authorization: `Bearer ${token}` }, signal: stop.signal });
  const reader = stream.body.pipeThrough(new TextDecoderStream()).getReader();
  assert.match((await reader.read()).value, /event: hello/);
  await ingest(sample());
  assert.match((await reader.read()).value, /event: report\ndata: {"report_id":\d+}/);
  stop.abort();
});
