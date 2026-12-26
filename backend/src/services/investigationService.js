// what investigating an incident does: it is assigned to whoever started it, the questions every
// investigation asks are answered from the stored logs, the advice becomes a checklist, and at the end a
// verdict is recorded. everything done is kept in the incident's history
import db from "../db/db.js";
import { record } from "../db/record.js";
import { leads, similarCases, similarGroups } from "./caseService.js";
import { fetchIncidentById } from "./incidentService.js";

// a background incident can hold hundreds of addresses. the checks look at the first ones
const MAX_ADDRESSES = 50;
const MAX_ACCOUNTS = 25;
const AFTER_HOURS = 24;

const VERDICTS = ["attack", "false_alarm", "expected"];
export const VERDICT_NAMES = { attack: "real attack", false_alarm: "false alarm", expected: "expected activity" };

const entities = (incident) => ({
  ips: incident.source_ips.slice(0, MAX_ADDRESSES),
  users: incident.users.slice(0, MAX_ACCOUNTS),
  hosts: incident.hosts,
  from: incident.first_seen,
  to: incident.last_seen
});

// did any of the addresses get in, anywhere, and had that account used that address before?
const gotIn = async ({ ips, from, to }) => {
  if (ips.length === 0) return [];
  const { rows } = await db.query(
    `SELECT l.source_ip AS ip, l.username, l.machine_id AS host, COUNT(*)::int AS times,
            MIN(l.event_time) AS first, MAX(l.event_time) AS last,
            (SELECT COUNT(*)::int FROM audit_logs b
             WHERE b.source_ip = l.source_ip AND b.username = l.username AND b.outcome = 'success'
               AND b.event_time < $2::timestamptz - interval '1 hour') AS before,
            (SELECT COUNT(*)::int FROM audit_logs b
             WHERE b.source_ip = l.source_ip AND b.username = l.username AND b.outcome = 'success'
               AND b.event_time > $3::timestamptz + interval '1 hour') AS later,
            (SELECT MIN(b.event_time) FROM audit_logs b
             WHERE b.source_ip = l.source_ip AND b.username = l.username AND b.outcome = 'success') AS first_ever
     FROM audit_logs l
     WHERE l.source_ip = ANY($1::text[]) AND l.outcome = 'success' AND l.username IS NOT NULL
     GROUP BY l.source_ip, l.username, l.machine_id
     ORDER BY first LIMIT 30`,
    [ips, from, to]
  );
  return rows;
};

// where the accounts usually log in from, before the incident
const usualPlaces = async ({ users, from }) => {
  if (users.length === 0) return [];
  const { rows } = await db.query(
    `SELECT username, source_ip AS ip, COUNT(*)::int AS times, MAX(event_time) AS last
     FROM audit_logs
     WHERE username = ANY($1::text[]) AND outcome = 'success' AND source_ip IS NOT NULL
       AND event_time < $2::timestamptz
     GROUP BY username, source_ip ORDER BY username, times DESC`,
    [users, from]
  );
  const byUser = new Map();
  for (const row of rows) {
    const list = byUser.get(row.username) ?? [];
    if (list.length < 3) list.push(row);
    byUser.set(row.username, list);
  }
  return [...byUser.entries()].map(([username, places]) => ({ username, places }));
};

// what the accounts did after the incident, and where else they logged in
const afterwards = async ({ users, ips, hosts, to }) => {
  if (users.length === 0 && ips.length === 0) return { events: [], kinds: [], hosts: [] };
  const params = [users, ips, to, `${AFTER_HOURS} hours`];
  const where = `(l.username = ANY($1::text[]) OR l.source_ip = ANY($2::text[]))
                 AND l.event_time > $3::timestamptz AND l.event_time <= $3::timestamptz + $4::interval`;
  const [events, kinds, elsewhere] = await Promise.all([
    db.query(
      `SELECT l.id, l.machine_id AS device_id, l.event_time AS timestamp, l.event_type, l.username, l.source_ip,
              lower(COALESCE(l.severity, 'info')) AS severity,
              try_jsonb(l.event_message) ->> 'summary' AS summary
       FROM audit_logs l WHERE ${where}
       ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], lower(COALESCE(l.severity, 'info'))),
                l.event_time LIMIT 12`,
      params
    ),
    db.query(
      `SELECT l.event_type AS kind, COUNT(*)::int AS events FROM audit_logs l WHERE ${where}
       GROUP BY 1 ORDER BY 2 DESC`,
      params
    ),
    db.query(
      `SELECT l.machine_id AS host, COUNT(*)::int AS events FROM audit_logs l
       WHERE ${where} AND l.machine_id <> ALL($5::text[]) GROUP BY 1 ORDER BY 2 DESC LIMIT 10`,
      [...params, hosts]
    )
  ]);
  return { events: events.rows, kinds: kinds.rows, hosts: elsewhere.rows };
};

// other incidents that share an address, an account on the same host (names like root are everywhere),
// or a host close in time
const linked = async (incident) => {
  const { rows } = await db.query(
    `SELECT i.id, i.title, i.severity, i.score, i.status, i.background, i.first_seen, i.last_seen,
            i.payload -> 'source_ips' ?| $2::text[] AS same_address,
            (i.payload -> 'users' ?| $3::text[] AND i.hosts && $4::text[]) AS same_account,
            i.hosts && $4::text[] AS same_host
     FROM incidents i
     WHERE i.id <> $1
       AND (i.payload -> 'source_ips' ?| $2::text[] OR (i.payload -> 'users' ?| $3::text[] AND i.hosts && $4::text[])
            OR (i.hosts && $4::text[] AND NOT i.background AND i.first_seen BETWEEN $5::timestamptz - interval '7 days' AND $6::timestamptz + interval '7 days'))
     ORDER BY i.background, i.score DESC, i.first_seen DESC LIMIT 12`,
    [incident.id, incident.source_ips.slice(0, MAX_ADDRESSES), incident.users.slice(0, MAX_ACCOUNTS), incident.hosts,
      incident.first_seen, incident.last_seen]
  );
  return rows;
};

const techniquesNearby = async (incident) => {
  const { rows } = await db.query(
    "SELECT DISTINCT unnest(techniques) AS t FROM incidents WHERE id <> $1 AND hosts && $2::text[] AND status <> 'dismissed'",
    [incident.id, incident.hosts]
  );
  return new Set(rows.map((r) => r.t));
};

// what an attacker does once inside. guessing passwords and probing are how they get there, not further
const STAGES_AFTER_LOGIN = ["privilege escalation", "persistence", "defense impairment", "stealth", "execution",
  "credential access", "lateral movement", "command and control", "exfiltration", "impact"];
const GETTING_IN = ["T1110", "T1589", "T1595", "T1078"];
const wentFurther = (incident) => [...new Set(incident.findings
  .filter((f) => f.technique && !GETTING_IN.includes(f.technique.split(".")[0]) && STAGES_AFTER_LOGIN.includes(f.tactic))
  .map((f) => f.tactic))];

// a first opinion, from the checks. the person investigating decides
const suggest = (incident, entries, after) => {
  const reasons = [];
  const went = wentFurther(incident);
  if (entries.length === 0) {
    reasons.push("none of the addresses ever logged in");
    // an attack on a website needs no login. the engine compares the answer with what the page usually sends
    if (went.length === 0 && incident.findings.some((f) => f.rule === "web_attack_answered")) {
      reasons.push("but the web server answered an attack with something it does not send to others");
      return { verdict: "unclear", reasons, advice: "ask the site for the same page and look at the answer. if it holds what a stranger must not see, treat this as a real attack." };
    }
    if (went.length === 0) {
      reasons.push(incident.background ? "it is background guessing by strangers" : "it got no further than trying");
      return { verdict: "expected", reasons, advice: "nothing got in. block the addresses if they keep coming, then close it as expected activity." };
    }
    reasons.push(`but it reached ${went.join(", ")}, without a login from outside`);
    return { verdict: "attack", reasons, advice: "something ran on the host without a login from these addresses. treat it as real until you know who did it." };
  }
  const familiar = entries.filter((e) => e.before >= 2);
  const strange = entries.filter((e) => e.before < 2);
  for (const e of familiar) reasons.push(`${e.username} had already logged in from ${e.ip} ${e.before} times before this`);
  for (const e of strange) reasons.push(`${e.username} had ${e.before === 0 ? "never" : "only once"} logged in from ${e.ip} before`);
  for (const e of entries.filter((x) => x.later > 0)) {
    reasons.push(`${e.username} logged in from ${e.ip} again ${e.later === 1 ? "once" : `${e.later} times`} later, as an owner would`);
  }
  if (went.length > 0) reasons.push(`after getting in it reached ${went.join(", ")}`);
  if (after.hosts.length > 0) reasons.push(`the same accounts or addresses were active on ${after.hosts.length} other host${after.hosts.length > 1 ? "s" : ""} afterwards`);
  if (strange.length > 0 && (went.length > 0 || after.hosts.length > 0)) {
    return { verdict: "attack", reasons, advice: "a new address got in and went further. contain first: end the sessions, reset the passwords, isolate the host." };
  }
  if (went.length === 0 && entries.every((e) => e.before >= 2 || e.later >= 2)) {
    return { verdict: "false_alarm", reasons, advice: "the account uses this address, before or after, and did nothing unusual. most likely its owner mistyped the password. ask them, then close it as a false alarm." };
  }
  return { verdict: "unclear", reasons, advice: "ask the owner of the account whether this was them before deciding." };
};

export const fetchInvestigation = async (id) => {
  const incident = await fetchIncidentById(id);
  if (!incident) return null;
  const e = entities(incident);
  const [entries, usual, after, others, nearby, steps] = await Promise.all([
    gotIn(e),
    usualPlaces(e),
    afterwards(e),
    linked(incident),
    techniquesNearby(incident),
    db.query(
      `SELECT id, position, title, why, added_by, done_by, done_at FROM investigation_steps
       WHERE incident_id = $1 ORDER BY position`,
      [id]
    )
  ]);
  return {
    incident_id: id,
    status: incident.status,
    assignee: incident.assignee,
    started: incident.investigation_started,
    verdict: incident.verdict,
    checked: { addresses: e.ips.length, of_addresses: incident.source_ips.length, accounts: e.users.length, hours_after: AFTER_HOURS },
    suggestion: suggest(incident, entries, after),
    got_in: entries,
    usual_places: usual,
    afterwards: after,
    linked: others,
    leads: leads(incident.techniques, nearby),
    groups: similarGroups(incident.techniques, 5),
    cases: similarCases(incident.techniques, 3).map(({ id: c, name, score }) => ({ id: c, name, score })),
    steps: steps.rows
  };
};

// the checklist starts as the incident's own advice, plus what every investigation should end with
const firstSteps = (incident) => [
  ...incident.recommendations.map((r) => ({ title: r.slice(0, 300), why: "advice from the rules that found it" })),
  { title: "write down what happened and why you decided so", why: "the next person to see these addresses will want to know" }
];

export const startInvestigation = async (id, by) => {
  const user = by.username;
  const started = await db.transaction(async (client) => {
    const { rows } = await client.query("SELECT status, assignee, payload FROM incidents WHERE id = $1 FOR UPDATE", [id]);
    if (!rows[0]) return false;
    const incident = { recommendations: rows[0].payload.recommendations ?? [] };
    await client.query(
      `UPDATE incidents SET status = 'investigating', assignee = $2, verdict = NULL,
              investigation_started = COALESCE(investigation_started, NOW()), updated_at = NOW()
       WHERE id = $1`,
      [id, user]
    );
    if (rows[0].status !== "investigating") {
      await client.query("INSERT INTO incident_notes (incident_id, kind, author, body) VALUES ($1, 'status', $2, $3)", [
        id, user, `${rows[0].status} to investigating`
      ]);
    }
    if (rows[0].assignee !== user) {
      await client.query("INSERT INTO incident_notes (incident_id, kind, author, body) VALUES ($1, 'assign', $2, $3)", [
        id, user, `taken by ${user}`
      ]);
    }
    const { rows: have } = await client.query("SELECT 1 FROM investigation_steps WHERE incident_id = $1 LIMIT 1", [id]);
    if (have.length === 0) {
      const steps = firstSteps(incident);
      await client.query(
        `INSERT INTO investigation_steps (incident_id, position, title, why)
         SELECT $1, n, title, why FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS s(title, why, n)`,
        [id, steps.map((s) => s.title), steps.map((s) => s.why)]
      );
    }
    if (rows[0].status !== "investigating" || rows[0].assignee !== user) await record(client, by, "incidents", `took incident ${id} to investigate it`);
    return true;
  });
  return started ? fetchInvestigation(id) : null;
};

export const addStep = async (id, title, by) => {
  const found = await db.transaction(async (client) => {
    // the lock keeps two people from taking the same position
    const { rowCount } = await client.query("SELECT 1 FROM incidents WHERE id = $1 FOR UPDATE", [id]);
    if (!rowCount) return false;
    await client.query(
      `INSERT INTO investigation_steps (incident_id, position, title, added_by)
       SELECT $1, COALESCE(MAX(position), 0) + 1, $2, $3 FROM investigation_steps WHERE incident_id = $1`,
      [id, title, by.username]
    );
    await record(client, by, "incidents", `added a step to incident ${id}: ${title}`);
    return true;
  });
  return found ? fetchInvestigation(id) : null;
};

export const markStep = async (id, stepId, done, by) => {
  const user = by.username;
  const found = await db.transaction(async (client) => {
    const { rows } = await client.query(
      `UPDATE investigation_steps SET done_by = CASE WHEN $3 THEN $4 END, done_at = CASE WHEN $3 THEN NOW() END
       WHERE incident_id = $1 AND id = $2 AND (done_at IS NULL) = $3 RETURNING title`,
      [id, stepId, done, user]
    );
    if (rows[0]) {
      await client.query("INSERT INTO incident_notes (incident_id, kind, author, body) VALUES ($1, 'step', $2, $3)", [
        id, user, `${done ? "done" : "undone"}: ${rows[0].title}`
      ]);
      await record(client, by, "incidents", `${done ? "ticked" : "unticked"} a step of incident ${id}: ${rows[0].title}`);
      return true;
    }
    const { rowCount } = await client.query("SELECT 1 FROM investigation_steps WHERE incident_id = $1 AND id = $2", [id, stepId]);
    return rowCount > 0;
  });
  return found ? fetchInvestigation(id) : null;
};

// closing with a verdict: a real attack or expected activity is resolved, a false alarm dismissed
export const decide = async (id, verdict, summary, by) => {
  const user = by.username;
  if (!VERDICTS.includes(verdict)) throw new Error("unknown verdict");
  const status = verdict === "false_alarm" ? "dismissed" : "resolved";
  const found = await db.transaction(async (client) => {
    const { rows } = await client.query("SELECT status FROM incidents WHERE id = $1 FOR UPDATE", [id]);
    if (!rows[0]) return false;
    await client.query(
      "UPDATE incidents SET status = $2, verdict = $3, assignee = COALESCE(assignee, $4), updated_at = NOW() WHERE id = $1",
      [id, status, verdict, user]
    );
    await client.query("INSERT INTO incident_notes (incident_id, kind, author, body) VALUES ($1, 'verdict', $2, $3)", [
      id, user, `${VERDICT_NAMES[verdict]}${summary ? `: ${summary}` : ""}`
    ]);
    if (rows[0].status !== status) {
      await client.query("INSERT INTO incident_notes (incident_id, kind, author, body) VALUES ($1, 'status', $2, $3)", [
        id, user, `${rows[0].status} to ${status}`
      ]);
    }
    await client.query(
      "UPDATE alerts SET status = 'resolved', updated_at = NOW() WHERE incident_id = $1 AND status <> 'resolved'",
      [id]
    );
    await record(client, by, "incidents", `closed incident ${id} as ${VERDICT_NAMES[verdict]}${summary ? `: ${summary}` : ""}`);
    return true;
  });
  return found ? fetchIncidentById(id) : null;
};

export { VERDICTS };

// the whole incident as a markdown file, to hand over or keep with a ticket
const when = (t) => (t ? new Date(t).toISOString().replace("T", " ").slice(0, 19) + " utc" : "unknown");
// most of it was written by strangers, into a log. left alone, a user name could bring its own table or a picture
// that everybody who opens the file asks the stranger's server for. links are spelled so that nobody clicks them
const text = (s) =>
  String(s ?? "")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/[\\`*_[\]<>|#~]/g, "\\$&")
    .replace(/:(?=\/\/)/g, "\\:")
    .replace(/\bwww\./gi, "www\\.");
const names = (list, max = 20) =>
  list.slice(0, max).map(text).join(", ") + (list.length > max ? ` and ${list.length - max} more` : "");

export const writeReport = async (id) => {
  const incident = await fetchIncidentById(id);
  if (!incident) return null;
  const inv = await fetchInvestigation(id);
  const out = [];
  out.push(`## incident ${incident.id}: ${text(incident.title)}`, "");
  out.push(`| | |`, `| :-- | :-- |`);
  out.push(`| status | ${incident.status}${incident.verdict ? `, ${VERDICT_NAMES[incident.verdict]}` : ""} |`);
  out.push(`| severity | ${incident.severity}, score ${incident.score} of 100 |`);
  out.push(`| hosts | ${names(incident.hosts) || "none"} |`);
  out.push(`| from | ${names(incident.source_ips) || "local"} |`);
  out.push(`| accounts | ${names(incident.users) || "none"} |`);
  out.push(`| when | ${when(incident.first_seen)} to ${when(incident.last_seen)}, ${incident.event_count} events |`);
  out.push(`| investigated by | ${text(incident.assignee ?? "nobody yet")}${incident.investigation_started ? `, since ${when(incident.investigation_started)}` : ""} |`);
  out.push(`| how far it got | ${names(incident.tactics)} |`, "");
  out.push("### what happened", "", text(incident.summary), "");
  out.push("### evidence", "");
  for (const f of incident.findings) {
    out.push(`- ${when(f.first_seen ?? f.timestamp)}, ${f.severity}: ${text(f.title)}${f.technique ? ` (${text(f.technique)})` : ""}`);
  }
  out.push("", "### what the checks found", "", `first opinion: **${inv.suggestion.verdict.replace("_", " ")}**. ${text(inv.suggestion.advice)}`, "");
  for (const r of inv.suggestion.reasons) out.push(`- ${text(r)}`);
  if (inv.got_in.length) {
    out.push("", "logins that worked from these addresses:", "");
    for (const g of inv.got_in) out.push(`- ${text(g.username)} from ${text(g.ip)} on ${text(g.host)}, ${g.times} times, logged in from there ${g.before} times before`);
  }
  if (inv.afterwards.kinds.length) {
    out.push("", `in the ${inv.checked.hours_after} hours after: ${inv.afterwards.kinds.map((k) => `${k.events} ${text(k.kind)}`).join(", ")}`);
  }
  if (inv.leads.length) {
    out.push("", "what real attacks that did the same went on to do:", "");
    for (const l of inv.leads) out.push(`- ${l.id} ${l.name} (${l.stage}), by ${l.by.slice(0, 3).join(", ")}${l.detectable ? "" : ". not visible in these logs"}`);
  }
  out.push("", "### checklist", "");
  for (const s of inv.steps) out.push(`- [${s.done_at ? "x" : " "}] ${text(s.title)}${s.done_at ? ` (${text(s.done_by)}, ${when(s.done_at)})` : ""}`);
  if (inv.steps.length === 0) out.push("not started");
  out.push("", "### history", "");
  for (const n of incident.notes) out.push(`- ${when(n.created_at)}, ${text(n.author)}, ${n.kind}: ${text(n.body)}`);
  if (incident.notes.length === 0) out.push("nothing yet");
  out.push("", "---", "", `written by the aegoria dashboard on ${when(new Date())}. att&ck data: © 2026 The MITRE Corporation, reproduced and distributed with its permission.`, "");
  return out.join("\n");
};
