import db from "../db/db.js";
import { badRequest, SEVERITIES } from "../lib/http.js";
import { newsOf, queueNews } from "./webhookService.js";

const RISK_LEVELS = ["low", "medium", "high", "critical", "unknown"];
const MAX_TIMELINE = 20_000;
const MAX_ALERTS = 5_000;
const MAX_INCIDENTS = 5_000;
const MAX_FINDINGS = 10_000;

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
// a cut can go through the middle of an emoji, and postgres refuses json with half a character
const clip = (value, max) => (value == null ? null : String(value).slice(0, max).toWellFormed());
const severityOf = (value) => {
  const s = String(value ?? "").toLowerCase();
  if (s === "warning") return "medium";
  return SEVERITIES.includes(s) ? s : "info";
};
// the engine's ids. anything that is not plainly one is treated as missing
const keyOf = (value) => (typeof value === "string" && /^[\w-]{1,64}$/.test(value) ? value : null);
const strings = (value, max = 100) =>
  Array.isArray(value) ? value.filter((v) => typeof v === "string").slice(0, max).map((v) => clip(v, 200)) : [];
const count = (value) => (Number.isFinite(Number(value)) ? Math.min(2 ** 31 - 1, Math.max(0, Math.round(Number(value)))) : 0);
const timeOf = (value) => {
  const date = new Date(value ?? "");
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
};

// rejects anything that is not the orchestrator's combined report shape
const validate = (body) => {
  if (!isObject(body)) throw badRequest("report must be a json object");
  if (typeof body.report_name !== "string" || !body.report_name.trim()) {
    throw badRequest("report_name is required");
  }
  const risk = Number(body.risk_score ?? 0);
  if (!Number.isFinite(risk) || risk < 0 || risk > 100) throw badRequest("risk_score must be 0 to 100");
  const level = String(body.risk_level ?? "unknown").toLowerCase();
  if (!RISK_LEVELS.includes(level)) throw badRequest(`risk_level must be one of: ${RISK_LEVELS.join(", ")}`);

  const timeline = body.attack_timeline?.events ?? [];
  if (!Array.isArray(timeline) || timeline.length > MAX_TIMELINE) {
    throw badRequest(`attack_timeline.events must be an array of at most ${MAX_TIMELINE}`);
  }
  const alerts = body.ai_analysis?.alerts ?? [];
  if (!Array.isArray(alerts) || alerts.length > MAX_ALERTS) {
    throw badRequest(`ai_analysis.alerts must be an array of at most ${MAX_ALERTS}`);
  }
  const list = (value, name, max) => {
    const items = value ?? [];
    if (!Array.isArray(items) || items.length > max) throw badRequest(`${name} must be an array of at most ${max}`);
    return items.filter(isObject);
  };
  const incidents = list(body.incidents, "incidents", MAX_INCIDENTS);
  // a short name of where imported logs came from. live and scanned reports have none
  const source = body.source ?? null;
  if (source !== null && (typeof source !== "string" || !/^[a-z0-9][a-z0-9-]{0,39}$/.test(source))) {
    throw badRequest("source must be up to 40 lowercase letters, digits and dashes");
  }
  const findings = list(body.findings, "findings", MAX_FINDINGS);

  // fields the dashboard casts in sql are normalized here so a bad value can never break a query
  const ai = isObject(body.ai_analysis) ? body.ai_analysis : {};
  const num = (value) => (Number.isFinite(Number(value)) ? Number(value) : null);
  const payload = {
    ...body,
    risk_score: Math.round(risk),
    risk_level: level,
    events_processed: Number.isInteger(body.events_processed) && body.events_processed >= 0 ? count(body.events_processed) : timeline.length,
    ai_analysis: {
      ...ai,
      ai_threat_score: num(ai.ai_threat_score),
      confidence_score: num(ai.confidence_score),
      ai_threat_classification: clip(ai.ai_threat_classification, 80),
      primary_mitre_technique: clip(ai.primary_mitre_technique, 40)
    }
  };

  return {
    payload,
    risk: Math.round(risk),
    level,
    timeline: timeline.filter(isObject),
    alerts: alerts.filter(isObject),
    incidents,
    findings,
    source
  };
};

const toLogRow = (event) => {
  const details = {
    source: "aegoria-rust",
    hostname: clip(event.hostname, 100),
    username: clip(event.username, 100),
    source_ip: clip(event.source_ip, 64),
    event_type: clip(event.event_type, 50),
    severity: severityOf(event.severity)
  };
  // only there when the engine knew them, so older rows and sparse events stay readable
  for (const [key, max] of [["command", 1000], ["process_name", 100], ["outcome", 20], ["destination_ip", 64],
    ["port", 10], ["mitre_technique", 20], ["raw_log", 1000]]) {
    if (event[key] !== undefined && event[key] !== null && event[key] !== "") details[key] = clip(event[key], max);
  }
  if (Number(event.repeat_count) > 1) details.repeat_count = count(event.repeat_count);
  return {
    key: keyOf(event.id),
    machine: clip(event.hostname, 50) || "aegoria-local",
    type: clip(event.event_type, 100) || "event",
    message: JSON.stringify({ summary: clip(event.description, 500) ?? "", details }),
    time: timeOf(event.timestamp),
    severity: details.severity,
    ip: details.source_ip || null,
    user: details.username || null,
    outcome: details.outcome ?? null
  };
};

const toIncidentRow = (incident, findings, views, source) => {
  const own = strings(incident.finding_ids, 1000).map((id) => findings.get(id)).filter(Boolean);
  return {
    key: keyOf(incident.id),
    title: clip(incident.title, 300) || "incident",
    summary: clip(incident.summary, 4000),
    severity: severityOf(incident.severity),
    score: Math.min(100, count(incident.score)),
    hosts: strings(incident.hosts).map((h) => clip(h, 50)),
    techniques: strings(incident.techniques),
    first_seen: timeOf(incident.first_seen),
    last_seen: timeOf(incident.last_seen),
    event_count: count(incident.event_count),
    background: incident.background === true,
    source,
    payload: {
      finding_ids: strings(incident.finding_ids, 1000),
      tactics: strings(incident.tactics),
      source_ips: strings(incident.source_ips),
      users: strings(incident.users),
      recommendations: strings(incident.recommendations),
      // the matrix adds these counts up in sql, so they have to be numbers
      findings: own.map((f) => ({ ...f, count: count(f.count), severity: severityOf(f.severity), event_ids: strings(f.event_ids) })),
      ai: views.get(incident.id) ?? null
    }
  };
};

const saveReport = async (client, body, { payload, risk, level, source }) => {
  const key = keyOf(body.report_id);
  // a report that arrives late must not replace a newer one
  const { rows } = await client.query(
    `INSERT INTO reports (report_name, generated_at, status, summary, risk_score, risk_level, payload, report_key, revision, source)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
     ON CONFLICT (report_key) DO UPDATE SET
       generated_at = EXCLUDED.generated_at, status = EXCLUDED.status, summary = EXCLUDED.summary,
       risk_score = EXCLUDED.risk_score, risk_level = EXCLUDED.risk_level, payload = EXCLUDED.payload,
       revision = EXCLUDED.revision, updated_at = NOW()
     WHERE reports.revision < EXCLUDED.revision
     RETURNING id, (xmax = 0) AS created`,
    [
      clip(body.report_name.trim(), 100),
      timeOf(body.generated_at) ?? new Date().toISOString(),
      clip(body.status ?? "complete", 50),
      clip(body.summary, 2000),
      risk,
      level,
      payload,
      key,
      count(body.revision),
      source
    ]
  );
  if (rows[0]) return { ...rows[0], stored: true };
  const existing = await client.query("SELECT id FROM reports WHERE report_key = $1", [key]);
  return { id: existing.rows[0].id, created: false, stored: false };
};

const saveEvents = async (client, reportId, timeline) => {
  const rows = timeline.map(toLogRow);
  if (!rows.length) return 0;
  // unnest keeps this to a single round trip
  const result = await client.query(
    `INSERT INTO audit_logs (machine_id, event_type, event_message, event_time, severity, event_key, report_id,
                             source_ip, username, outcome)
     SELECT m, t, msg, tm::timestamp, s, k, $7, ip, us, oc
     FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $8::text[], $9::text[], $10::text[])
       AS u(m, t, msg, tm, s, k, ip, us, oc)
     ON CONFLICT (event_key) DO NOTHING`,
    [...["machine", "type", "message", "time", "severity", "key"].map((name) => rows.map((r) => r[name])), reportId,
      ...["ip", "user", "outcome"].map((name) => rows.map((r) => r[name]))]
  );
  return result.rowCount;
};

// attacks grow while they are going on, so a known incident is updated. its status is the operator's
// and only changes when something new happens in an incident that was thought to be over
// an import only ever touches what it brought in. logs that overlap with what this system saw itself
// leave those incidents and alerts as they are, so removing the import cannot take them along
const saveIncidents = async (client, reportId, incidents, source) => {
  const reopened = [];
  const news = [];
  for (const i of incidents) {
    const before = await client.query("SELECT id, status, severity, last_seen, payload -> 'finding_ids' AS findings FROM incidents WHERE incident_key = $1 FOR UPDATE", [i.key]);
    const known = before.rows[0];
    const grew = known && i.payload.finding_ids.some((id) => !(known.findings ?? []).includes(id));
    const { rows } = await client.query(
      `INSERT INTO incidents (incident_key, report_id, title, summary, severity, score, hosts, techniques,
                              first_seen, last_seen, event_count, payload, background, source)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
       ON CONFLICT (incident_key) DO UPDATE SET
         report_id = EXCLUDED.report_id, title = EXCLUDED.title, summary = EXCLUDED.summary,
         severity = EXCLUDED.severity, score = EXCLUDED.score, hosts = EXCLUDED.hosts,
         techniques = EXCLUDED.techniques, first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen,
         event_count = EXCLUDED.event_count, payload = EXCLUDED.payload, background = EXCLUDED.background,
         source = EXCLUDED.source, updated_at = NOW()
       WHERE EXCLUDED.source IS NULL OR incidents.source IS NOT DISTINCT FROM EXCLUDED.source
       RETURNING id`,
      [i.key, reportId, i.title, i.summary, i.severity, i.score, i.hosts, i.techniques,
        i.first_seen, i.last_seen, i.event_count, i.payload, i.background, i.source]
    );
    if (!rows[0]) continue;
    let reopenedBy = null;
    if (grew && known.status === "resolved") {
      reopened.push(rows[0].id);
      await client.query("UPDATE incidents SET status = 'open' WHERE id = $1", [rows[0].id]);
      const note = await client.query(
        "INSERT INTO incident_notes (incident_id, kind, author, body) VALUES ($1, 'status', 'aegoria', 'resolved to open, new activity was found') RETURNING id",
        [rows[0].id]
      );
      reopenedBy = note.rows[0].id;
    }
    const found = newsOf(i, known, reopenedBy);
    if (found) news.push({ id: rows[0].id, severity: i.severity, ...found });
  }
  if (news.length) await queueNews(client, news);

  // two incidents can turn out to be one. the one that was absorbed goes away, unless someone
  // already worked on it
  await client.query(
    `DELETE FROM incidents i
     WHERE i.status = 'open' AND NOT (i.incident_key = ANY($1::text[]))
       AND (i.payload -> 'finding_ids') ?| $2::text[]
       AND NOT EXISTS (SELECT 1 FROM incident_notes n WHERE n.incident_id = i.id)
       AND i.source IS NOT DISTINCT FROM $3`,
    [incidents.map((i) => i.key), incidents.flatMap((i) => i.payload.finding_ids), source]
  );
  return reopened.length;
};

const toAlertRow = (alert) => ({
  key: keyOf(alert.alert_id),
  score: Math.min(1, Math.max(0, Number(alert.final_score) || 0)),
  title: clip(alert.title ?? alert.fired_rules?.[0]?.name ?? alert.source ?? "ai detection", 300),
  description: clip(alert.description ?? alert.fired_rules?.[0]?.description, 2000) ?? "",
  severity: severityOf(alert.severity),
  time: timeOf(alert.timestamp),
  machine: clip(alert.host, 50),
  event: keyOf(alert.event_ids?.[0]),
  finding: keyOf(alert.finding_id),
  payload: JSON.stringify({
    source: clip(alert.source, 20),
    entity: clip(alert.entity_name, 100),
    entity_type: clip(alert.entity_type, 20),
    source_ip: clip(alert.source_ip, 64),
    classification: clip(alert.classification, 80),
    techniques: strings(alert.techniques),
    tactics: strings(alert.tactics),
    anomaly_score: Number(alert.anomaly_score) || 0,
    rule_score: Number(alert.rule_score) || 0,
    model_agrees: alert.model_agrees === true,
    reasons: Array.isArray(alert.reasons) ? alert.reasons.filter(isObject).slice(0, 10) : [],
    actions: strings(alert.recommended_actions, 10),
    event_count: count(alert.event_count)
  })
});

const saveAlerts = async (client, reportId, alerts, source) => {
  // the same alert twice in one statement would make postgres refuse all of them
  const rows = [...new Map(alerts.map(toAlertRow).map((r, n) => [r.key ?? n, r])).values()];
  if (!rows.length) return 0;
  const { rows: saved } = await client.query(
    `INSERT INTO alerts (alert_key, anomaly_score, alert_type, description, severity, created_at, machine_id, payload,
                         audit_id, incident_id, report_id, status)
     SELECT k, sc, ti, de, sv, COALESCE(tm::timestamp, NOW()), COALESCE(m, l.machine_id), p::jsonb, l.id, i.id, $10,
            CASE WHEN i.status IN ('resolved', 'dismissed') THEN 'resolved' ELSE 'open' END
     FROM unnest($1::text[], $2::float8[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $11::text[])
       AS u(k, sc, ti, de, sv, tm, m, p, ev, fi)
     LEFT JOIN audit_logs l ON l.event_key = ev
     LEFT JOIN LATERAL (SELECT id, status FROM incidents WHERE payload -> 'finding_ids' ? fi ORDER BY id LIMIT 1) i ON TRUE
     ON CONFLICT (alert_key) DO UPDATE SET
       anomaly_score = EXCLUDED.anomaly_score, alert_type = EXCLUDED.alert_type, description = EXCLUDED.description,
       severity = EXCLUDED.severity, payload = EXCLUDED.payload, audit_id = COALESCE(EXCLUDED.audit_id, alerts.audit_id),
       incident_id = COALESCE(EXCLUDED.incident_id, alerts.incident_id), report_id = EXCLUDED.report_id
     WHERE $12::text IS NULL OR alerts.report_id IN (SELECT id FROM reports WHERE source = $12)
     RETURNING (xmax = 0) AS created`,
    [...["key", "score", "title", "description", "severity", "time", "machine", "payload", "event"]
      .map((name) => rows.map((r) => r[name])), reportId, rows.map((r) => r.finding), source]
  );
  return saved.filter((r) => r.created).length;
};

export const ingestReport = async (body) => {
  const valid = validate(body);
  const findings = new Map(valid.findings.map((f) => [f.id, f]));
  const views = new Map(
    (Array.isArray(body.ai_analysis?.incidents) ? body.ai_analysis.incidents : []).filter(isObject).map((v) => [v.incident_id, v])
  );
  const incidents = valid.incidents.map((i) => toIncidentRow(i, findings, views, valid.source)).filter((i) => i.key);

  return db.transaction(async (client) => {
    // one at a time: two reports about the same attack would otherwise lock each other's rows
    await client.query("SELECT pg_advisory_xact_lock(7270014)");
    const report = await saveReport(client, body, valid);
    if (!report.stored) return { ...report, logs_ingested: 0, alerts_ingested: 0, incidents: 0 };
    const logs = await saveEvents(client, report.id, valid.timeline);
    const reopened = await saveIncidents(client, report.id, incidents, valid.source);
    const alerts = await saveAlerts(client, report.id, valid.alerts, valid.source);
    return { ...report, logs_ingested: logs, alerts_ingested: alerts, incidents: incidents.length, incidents_reopened: reopened };
  });
};

export const fetchReports = async ({ limit, offset }) => {
  const result = await db.query(
    `SELECT id, report_name, generated_at, status, summary, risk_score, risk_level, source,
            (payload ->> 'events_processed')::int AS events_processed,
            payload -> 'ai_analysis' ->> 'ai_threat_classification' AS ai_classification,
            (payload -> 'ai_analysis' ->> 'ai_threat_score')::float AS ai_score,
            jsonb_array_length(CASE jsonb_typeof(payload -> 'incidents') WHEN 'array' THEN payload -> 'incidents' ELSE '[]' END) AS incidents,
            COUNT(*) OVER ()::int AS total
     FROM reports
     WHERE payload IS NOT NULL
     ORDER BY generated_at DESC NULLS LAST, id DESC
     LIMIT $1 OFFSET $2`,
    [limit, offset]
  );
  const total = result.rows[0]?.total ?? 0;
  return { items: result.rows.map(({ total: _t, ...row }) => row), total, limit, offset };
};

export const fetchReportById = async (id) => {
  const result = await db.query(
    `SELECT id, report_name, generated_at, status, summary, risk_score, risk_level, source, payload
     FROM reports WHERE id = $1`,
    [id]
  );
  const report = result.rows[0];
  if (!report) return null;
  // the payload speaks in the engine's ids, the console links with ours
  const { rows } = await db.query(
    "SELECT id, incident_key, status FROM incidents WHERE incident_key = ANY($1::text[])",
    [(Array.isArray(report.payload?.incidents) ? report.payload.incidents : []).map((i) => String(i?.id))]
  );
  report.incident_links = Object.fromEntries(rows.map((r) => [r.incident_key, { id: r.id, status: r.status }]));
  return report;
};
