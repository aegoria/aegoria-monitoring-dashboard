import assert from "node:assert/strict";
import http from "node:http";
import { after, before, beforeEach, test } from "node:test";

import { PASSWORD, sample, start } from "./server.js";

const fixture = sample();
let server, config, db, base, ingest, token;

const call = (path, options = {}) => server.call(path, { as: token, ...options });

before(async () => {
  server = await start("aegoria_test");
  ({ config, db, base, ingest } = server);
  token = (await server.signIn("admin", PASSWORD)).body.token;
});

beforeEach(() => db.query("TRUNCATE incident_notes, incidents, alerts, audit_logs, reports RESTART IDENTITY CASCADE"));

after(() => server?.stop());

test("everything but health and sign in needs a session", async () => {
  for (const path of ["/incidents", "/alerts", "/logs", "/devices", "/reports", "/reports/1", "/dashboard/summary", "/attack",
    "/search?q=a", "/system", "/live", "/cases", "/cases/C0024", "/techniques/T1110", "/addresses", "/imports",
    "/groups", "/groups/G0016", "/software/S0154", "/library", "/addresses/blocklist", "/incidents/1/investigation", "/incidents/1/report"]) {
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
  report.events_processed = 2 ** 40;
  // names are cut after 200 characters, here through the middle of the last one
  report.incidents[0].users = [`${"x".repeat(199)}\u{1f600}`];
  assert.equal((await ingest(report)).status, 201);
  assert.equal((await call("/attack")).status, 200);
  assert.equal((await call("/alerts")).status, 200);
  assert.equal((await call("/reports")).status, 200);
});

test("zero bytes in a request are an answer, not an error", async () => {
  for (const path of ["/alerts?q=a%00b", "/devices/a%00b", "/logs?q=%00"]) assert.equal((await call(path)).status, 400, path);
  assert.equal((await server.signIn("ad\0min", "wrong")).status, 401);
  await ingest(sample());
  assert.equal((await call("/incidents/1/notes", { method: "POST", body: { body: "a\0b" } })).body.notes[0].body, "ab");
});

test("what a stranger wrote into a log stays text in the file for a ticket", async () => {
  const report = sample();
  const [incident] = report.incidents;
  incident.title = "login of [x](http://203.0.113.9/a) | ![](http://203.0.113.9/b.png)";
  incident.users = ["a|b", "<img src=//203.0.113.9/c>", "`d`", "www.e.example"];
  incident.summary = "# one\n\n| two |";
  await ingest(report);
  const { id } = (await call("/incidents")).body.items.find((i) => i.title === incident.title);
  await call(`/incidents/${id}/notes`, { method: "POST", body: { body: "see **this**\n# not a heading" } });
  const { body: text } = await call(`/incidents/${id}/report`);
  assert.ok(text.includes(String.raw`login of \[x\](http\://203.0.113.9/a) \| !\[\](http\://203.0.113.9/b.png)`));
  assert.ok(text.includes(String.raw`| accounts | a\|b, \<img src=//203.0.113.9/c\>, \`d\`, www\.e.example |`));
  assert.ok(text.includes(String.raw`\# one \| two \|`));
  assert.ok(text.includes(String.raw`note: see \*\*this\*\* \# not a heading`));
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
  assert.equal(body.logs, null);
});

test("the system page says how much each log brings in, whatever a report claims", async () => {
  const log = { path: "/var/log/audit/audit.log", lines: 600, events: 100, events_per_day: 2400 };
  await ingest({ ...sample(), logs: [log, { path: "odd", lines: -5, events: "many" }, { path: 7 }, null] });
  assert.deepEqual((await call("/system")).body.logs.items, [log, { path: "odd", lines: 0, events: 0, events_per_day: 0 }]);
  // logs from elsewhere say nothing about this system
  await ingest({ ...sample(), report_id: "imported", source: "secrepo", generated_at: "2030-01-01T00:00:00Z", logs: [] });
  assert.equal((await call("/system")).body.logs.items.length, 2);
});

test("the other services get our token, and their refusal is passed on", async () => {
  const seen = [];
  const service = http.createServer((req, res) => {
    seen.push(req.headers.authorization);
    const open = req.url === "/health" || req.headers.authorization === "Bearer right";
    res.writeHead(open ? 200 : 401, { "Content-Type": "application/json" });
    res.end(JSON.stringify(open ? { running: true, version: "9" } : { error: "send a token" }));
  }).listen(0, "127.0.0.1");
  await new Promise((done) => service.once("listening", done));
  const before = { services: config.services, serviceToken: config.serviceToken };
  const url = `http://127.0.0.1:${service.address().port}`;
  try {
    Object.assign(config, { services: { engine: url, ai: url }, serviceToken: "" });
    const { engine } = (await call("/system")).body;
    assert.deepEqual([engine.up, engine.stream, engine.refused], [true, null, "send a token"]);
    assert.ok(seen.every((header) => header === undefined));

    config.serviceToken = "right";
    const { engine: known, ai } = (await call("/system")).body;
    assert.deepEqual([known.stream.running, known.refused, ai.refused], [true, null, null]);
  } finally {
    Object.assign(config, before);
    service.closeAllConnections();
    service.close();
  }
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

test("incidents come with the real attacks that used the same techniques", async () => {
  await ingest(sample());
  const top = (await call("/incidents")).body.items[0];
  const { body: incident } = await call(`/incidents/${top.id}`);
  assert.ok(incident.similar_cases.length > 0);
  for (const c of incident.similar_cases) {
    assert.match(c.id, /^C\d{4}$/);
    assert.ok(c.shared.length > 0 && c.shared.every((t) => incident.techniques.some((ours) => t.ours === ours || t.ours.startsWith(ours))));
  }
  assert.deepEqual(Object.keys(incident.technique_info).sort(), [...incident.techniques].sort());
  for (const c of incident.similar_cases) assert.equal(new Set(c.shared.map((t) => t.id)).size, c.shared.length, c.name);

  const { body: cases } = await call("/cases");
  assert.equal(cases.about.version, "20.1");
  assert.ok(cases.about.notice.includes("MITRE"));
  assert.ok(cases.items.length > 40 && cases.items.some((c) => c.seen_here > 0));
  const spraying = (await call("/cases?technique=T1110")).body.items;
  assert.ok(spraying.length > 0 && spraying.length < cases.items.length);
  assert.equal((await call("/cases?q=solarwinds")).body.items[0].id, "C0024");

  const { body: solarwinds } = await call("/cases/C0024");
  assert.ok(solarwinds.techniques.length > 50 && solarwinds.techniques.every((t) => t.name && t.how !== undefined));
  assert.equal((await call("/cases/C9999")).status, 404);
  assert.equal((await call("/cases/nope")).status, 400);
});

test("techniques explain themselves, also under their old numbers", async () => {
  const { body: moved } = await call("/techniques/T1070.002");
  assert.equal(moved.id, "T1685.006");
  assert.equal(moved.moved_from, "T1070.002");
  const { body: spraying } = await call("/techniques/t1110.003");
  assert.equal(spraying.name, "password spraying");
  assert.equal(spraying.parent.id, "T1110");
  assert.ok(spraying.mitigations.length > 0 && spraying.cases.every((c) => c.how));
  assert.ok((await call("/techniques/T1110")).body.subtechniques.length >= 4);
  assert.equal((await call("/techniques/T9999")).status, 404);
  assert.equal((await call("/techniques/x;drop")).status, 400);

  // the matrix only uses the stages of the release we ship
  await ingest(sample());
  const stages = new Set(["reconnaissance", "resource development", "initial access", "execution", "persistence",
    "privilege escalation", "stealth", "defense impairment", "credential access", "discovery", "lateral movement",
    "collection", "command and control", "exfiltration", "impact"]);
  assert.ok((await call("/attack")).body.every((t) => stages.has(t.tactic)));
});

test("every address that tried to log in has a page", async () => {
  await ingest(sample());
  const { body: list } = await call("/addresses");
  assert.ok(list.total > 0);
  const busiest = list.items[0];
  assert.ok(busiest.events > 0 && busiest.hosts.length > 0);
  const { body: one } = await call(`/addresses/${busiest.ip}`);
  assert.equal(one.events, busiest.events);
  assert.ok(one.recent.length > 0 && one.account_names.length > 0 && one.days.length > 0);
  const gotIn = (await call("/addresses?got_in=true")).body.items;
  assert.ok(gotIn.every((a) => a.successes > 0));
  assert.equal((await call("/addresses/10.255.255.254")).status, 404);
  assert.equal((await call("/addresses/not-an-ip")).status, 400);
});

test("imports are kept apart, and can be removed without a trace", async () => {
  await ingest(sample());
  // other logs: every id is different
  const imported = JSON.parse(JSON.stringify(sample()).replace(/"[0-9a-f]{8}-/g, '"0000beef-'));
  imported.report_id = "imported";
  imported.source = "secrepo";
  assert.equal((await ingest(imported)).status, 201);
  assert.equal((await ingest({ ...imported, source: "Not Valid" })).status, 400);

  const { body: imports } = await call("/imports");
  assert.equal(imports.length, 1);
  assert.equal(imports[0].source, "secrepo");
  assert.equal(imports[0].incidents, fixture.incidents.length);
  assert.equal((await call("/incidents?source=secrepo")).body.total, fixture.incidents.length);

  const removed = await call("/imports/secrepo", { method: "DELETE" });
  assert.deepEqual(removed.body, { source: "secrepo", reports: 1, incidents: fixture.incidents.length });
  assert.equal((await call("/incidents")).body.total, fixture.incidents.length);
  assert.equal((await call("/logs")).body.total, fixture.attack_timeline.events.length);
  assert.equal((await call("/imports/secrepo", { method: "DELETE" })).status, 404);
  assert.equal((await call("/imports/Bad%20Name", { method: "DELETE" })).status, 400);
});

test("an import that overlaps this system's own data leaves it alone", async () => {
  await ingest(sample());
  const own = (await call("/incidents")).body.items[0];
  await call(`/incidents/${own.id}/notes`, { method: "POST", body: { body: "ours" } });
  const before = await call("/dashboard/summary");
  // the same logs again, brought in as an import
  assert.equal((await ingest({ ...sample(), report_id: "again", source: "copy" })).status, 201);
  assert.equal((await call("/incidents?source=copy")).body.total, 0);
  await call("/imports/copy", { method: "DELETE" });
  const after = await call("/dashboard/summary");
  for (const key of ["events", "alerts", "incidents"]) assert.equal(after.body[key], before.body[key], key);
  assert.deepEqual((await call(`/incidents/${own.id}`)).body.notes.map((n) => n.body), ["ours"]);
});

test("strangers who only guessed are kept out of the way", async () => {
  const report = sample();
  report.incidents[0].background = true;
  await ingest(report);
  const attacks = (await call("/incidents?kind=attacks")).body;
  const background = (await call("/incidents?kind=background")).body;
  assert.equal(attacks.total, fixture.incidents.length - 1);
  assert.equal(background.total, 1);
  assert.equal(background.items[0].background, true);
  const { body: summary } = await call("/dashboard/summary");
  assert.equal(summary.active_incidents, fixture.incidents.length - 1);
  assert.equal(summary.background_incidents, 1);
});

const takeover = async () => {
  await ingest(sample());
  return (await call("/incidents?q=host%20takeover")).body.items[0];
};

test("investigating takes the incident, checks the logs and makes a checklist", async () => {
  const incident = await takeover();
  const { status, body } = await call(`/incidents/${incident.id}/investigation`, { method: "POST" });
  assert.equal(status, 200);
  assert.equal(body.status, "investigating");
  assert.equal(body.assignee, config.auth.username);
  // the attacker got in as backup, from an address that account never used
  const entry = body.got_in.find((g) => g.ip === "203.0.113.66");
  assert.equal(entry.username, "backup");
  assert.equal(entry.before, 0);
  assert.equal(body.suggestion.verdict, "attack");
  assert.ok(body.suggestion.reasons.some((r) => r.includes("never logged in from 203.0.113.66")));
  assert.ok(body.leads.length > 0 && body.leads.every((l) => l.by.length > 0 && l.stage));
  assert.ok(body.groups.length > 0 && body.cases.length > 0);
  const detail = (await call(`/incidents/${incident.id}`)).body;
  assert.equal(body.steps.length, detail.recommendations.length + 1);
  // starting again changes nothing
  const again = (await call(`/incidents/${incident.id}/investigation`, { method: "POST" })).body;
  assert.equal(again.steps.length, body.steps.length);
  assert.deepEqual(detail.notes.map((n) => n.kind), ["status", "assign"]);
});

test("the checklist and the verdict are kept, with who did what", async () => {
  const incident = await takeover();
  const started = (await call(`/incidents/${incident.id}/investigation`, { method: "POST" })).body;
  const step = started.steps[0];
  const done = (await call(`/incidents/${incident.id}/steps/${step.id}`, { method: "PATCH", body: { done: true } })).body;
  assert.equal(done.steps[0].done_by, config.auth.username);
  assert.ok(done.steps[0].done_at);
  const added = await call(`/incidents/${incident.id}/steps`, { method: "POST", body: { title: "call the backup owner" } });
  assert.equal(added.status, 201);
  assert.equal(added.body.steps.at(-1).title, "call the backup owner");
  assert.equal((await call(`/incidents/${incident.id}/steps/${step.id}`, { method: "PATCH", body: { done: "yes" } })).status, 400);
  assert.equal((await call(`/incidents/${incident.id}/steps/999999`, { method: "PATCH", body: { done: true } })).status, 404);
  assert.equal((await call(`/incidents/${incident.id}/verdict`, { method: "POST", body: { verdict: "maybe" } })).status, 400);

  const closed = await call(`/incidents/${incident.id}/verdict`, { method: "POST", body: { verdict: "attack", summary: "backup was taken over" } });
  assert.equal(closed.body.status, "resolved");
  assert.equal(closed.body.verdict, "attack");
  assert.ok(closed.body.notes.some((n) => n.kind === "verdict" && n.body === "real attack: backup was taken over"));
  assert.ok(closed.body.notes.some((n) => n.kind === "step" && n.body.startsWith("done: ")));
  assert.ok(closed.body.alerts.every((a) => a.status === "resolved"));

  const report = await fetch(`${base}/incidents/${incident.id}/report`, { headers: { Authorization: `Bearer ${token}` } });
  assert.equal(report.status, 200);
  assert.match(report.headers.get("content-disposition"), /incident-\d+\.md/);
  const text = await report.text();
  assert.ok(text.startsWith(`## incident ${incident.id}: host takeover`));
  assert.ok(!/^# /m.test(text), "no top level heading");
  assert.ok(text.includes("resolved, real attack") && text.includes("- [x] ") && text.includes("The MITRE Corporation"));

  // an address of a real attack is on the blocklist, whatever its failures
  const list = await (await fetch(`${base}/addresses/blocklist?failures=100000`, { headers: { Authorization: `Bearer ${token}` } })).text();
  assert.ok(list.includes("203.0.113.66  # part of an incident judged a real attack"));
  assert.ok(list.split("\n").filter((l) => l && !l.startsWith("#")).every((l) => !l.startsWith("10.")));

  // reopening clears the verdict
  const reopened = (await call(`/incidents/${incident.id}/status`, { method: "PATCH", body: { status: "open" } })).body;
  assert.equal(reopened.verdict, null);
});

test("an owner who mistyped is told apart from a stranger", async () => {
  const incident = await takeover();
  // backup used that address on three earlier days
  for (const day of [3, 2, 1]) {
    await db.query(
      `INSERT INTO audit_logs (machine_id, event_type, event_time, source_ip, username, outcome, severity, event_message)
       VALUES ('web-prod-01', 'authentication', $1::timestamp - ($2 || ' days')::interval, '203.0.113.66', 'backup', 'success', 'low', '{}')`,
      [incident.first_seen, day]
    );
  }
  const { body } = await call(`/incidents/${incident.id}/investigation`);
  assert.equal(body.got_in.find((g) => g.ip === "203.0.113.66").before, 3);
  assert.ok(body.suggestion.reasons.some((r) => r.includes("already logged in from 203.0.113.66 3 times")));
  assert.ok(body.usual_places.find((u) => u.username === "backup").places.some((p) => p.ip === "203.0.113.66"));
  // the login during the incident is not one of the usual places, whatever time zone the api runs in
  assert.equal(body.usual_places.find((u) => u.username === "backup").places.find((p) => p.ip === "203.0.113.66").times, 3);
  // it went on to privilege escalation, so it is not called a false alarm
  assert.notEqual(body.suggestion.verdict, "false_alarm");
});

test("an attack that a website answered is not waved through because nobody logged in", async () => {
  const report = sample();
  const [incident] = report.incidents;
  const finding = { ...report.findings.find((f) => f.id === incident.finding_ids[0]), rule: "web_attack_answered", tactic: "initial access", technique: "T1190" };
  Object.assign(incident, { title: "possible web server compromise", finding_ids: [finding.id], source_ips: ["198.51.100.99", "dsl-17.example.net"] });
  await ingest({ ...report, findings: [finding], incidents: [incident] });
  const { id } = (await call("/incidents?q=possible%20web")).body.items[0];
  const { suggestion } = (await call(`/incidents/${id}/investigation`)).body;
  assert.equal(suggestion.verdict, "unclear");
  assert.ok(suggestion.reasons.some((r) => r.includes("the web server answered")));

  // a firewall can only do something with addresses
  await call(`/incidents/${id}/verdict`, { method: "POST", body: { verdict: "attack" } });
  const list = await (await fetch(`${base}/addresses/blocklist?failures=100000`, { headers: { Authorization: `Bearer ${token}` } })).text();
  assert.ok(list.includes("198.51.100.99  #") && !list.includes("dsl-17"));
});

test("the sample data loads over what is there", async () => {
  await ingest(sample());
  await call("/incidents/1/investigation", { method: "POST" });
  const { runSqlFile } = await import("../src/db/db.js");
  await runSqlFile("seed_data.sql");
  await runSqlFile("schema.sql");
  assert.equal((await call("/incidents")).body.total, 0);
  assert.ok((await call("/logs")).body.total > 50);
  assert.equal((await call("/auth/me")).status, 200); // accounts are left alone
});

test("threat groups, their software and the published reports", async () => {
  const groups = (await call("/groups")).body;
  assert.ok(groups.items.length > 150);
  assert.ok(groups.about.reports > 1500);
  const apt29 = (await call("/groups/G0016")).body;
  assert.equal(apt29.name, "APT29");
  assert.ok(apt29.techniques.length > 20 && apt29.techniques.every((t) => t.name && "seen_here" in t));
  assert.ok(apt29.references.length > 5 && apt29.references.every((r) => r.url.startsWith("http")));
  assert.ok(apt29.cases.some((c) => c.id === "C0024"));
  const tool = (await call(`/software/${apt29.software[0].id}`)).body;
  assert.ok(tool.groups.some((g) => g.id === "G0016"));
  const library = (await call("/library?q=sandworm&limit=5")).body;
  assert.ok(library.total > 0 && library.items.length <= 5);
  assert.ok(library.items.every((r) => r.about.length > 0));
  assert.equal((await call("/library?about=G0016")).body.total, apt29.references.length);
  assert.equal((await call("/groups/X1")).status, 400);
  assert.equal((await call("/groups/G9999")).status, 404);
  assert.equal((await call("/library?year=abc")).status, 400);
});
