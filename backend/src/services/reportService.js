import db from "../db/db.js";
import { badRequest, SEVERITIES } from "../lib/http.js";

const RISK_LEVELS = ["low", "medium", "high", "critical", "unknown"];
const MAX_TIMELINE = 20_000;
const MAX_ALERTS = 5_000;

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const clip = (value, max) => (value == null ? null : String(value).slice(0, max));
const severityOf = (value) => {
  const s = String(value ?? "").toLowerCase();
  if (s === "warning") return "medium";
  return SEVERITIES.includes(s) ? s : "info";
};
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
  // fields the dashboard casts in sql are normalized here so a bad value can never break a query
  const ai = isObject(body.ai_analysis) ? body.ai_analysis : {};
  const num = (value) => (Number.isFinite(Number(value)) ? Number(value) : null);
  const payload = {
    ...body,
    risk_score: Math.round(risk),
    risk_level: level,
    events_processed: Number.isInteger(body.events_processed) && body.events_processed >= 0 ? body.events_processed : timeline.length,
    ai_analysis: {
      ...ai,
      ai_threat_score: num(ai.ai_threat_score),
      confidence_score: num(ai.confidence_score),
      ai_threat_classification: clip(ai.ai_threat_classification, 80),
      primary_mitre_technique: clip(ai.primary_mitre_technique, 40)
    }
  };

  return { payload, risk: Math.round(risk), level, timeline: timeline.filter(isObject), alerts: alerts.filter(isObject) };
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
  return {
    machine: clip(event.hostname, 50) || "aegoria-local",
    type: clip(event.event_type, 100) || "event",
    message: JSON.stringify({ summary: clip(event.description, 500) ?? "", details }),
    time: timeOf(event.timestamp),
    severity: details.severity
  };
};

const describeAlert = (alert) => {
  const rule = alert.fired_rules?.[0];
  const parts = [
    `score=${Number(alert.final_score ?? 0).toFixed(2)}`,
    alert.entity_name ? `${alert.entity_type ?? "entity"}=${alert.entity_name}` : null,
    rule?.name ? `rule=${rule.name}` : null,
    Array.isArray(alert.techniques) && alert.techniques.length ? `mitre=${alert.techniques.join(",")}` : null
  ].filter(Boolean);
  const lead = rule?.description ?? `${String(alert.source ?? "ai").toLowerCase()} detection`;
  return clip(`${lead} (${parts.join(", ")})`, 2000);
};

export const ingestReport = async (body) => {
  const { payload, risk, level, timeline, alerts } = validate(body);

  return db.transaction(async (client) => {
    const report = await client.query(
      `INSERT INTO reports (report_name, generated_at, status, summary, risk_score, risk_level, payload)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
      [
        clip(body.report_name.trim(), 100),
        timeOf(body.generated_at) ?? new Date().toISOString(),
        clip(body.status ?? "complete", 50),
        clip(body.summary, 2000),
        risk,
        level,
        payload
      ]
    );
    const reportId = report.rows[0].id;

    // bulk insert through unnest keeps this to a single round trip
    const rows = timeline.map(toLogRow);
    let logIds = [];
    if (rows.length) {
      const inserted = await client.query(
        `INSERT INTO audit_logs (machine_id, event_type, event_message, event_time, severity, report_id)
         SELECT m, t, msg, tm::timestamp, s, $6
         FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) AS u(m, t, msg, tm, s)
         RETURNING id`,
        [
          rows.map((r) => r.machine),
          rows.map((r) => r.type),
          rows.map((r) => r.message),
          rows.map((r) => r.time),
          rows.map((r) => r.severity),
          reportId
        ]
      );
      logIds = inserted.rows.map((r) => r.id);
    }

    // link each ai alert to the log line it came from: same instant and same user or host
    const index = new Map();
    timeline.forEach((event, i) => {
      const at = timeOf(event.timestamp);
      for (const who of [event.username, event.hostname]) {
        if (at && who && logIds[i]) index.set(`${at}|${who}`, logIds[i]);
      }
    });

    if (alerts.length) {
      await client.query(
        `INSERT INTO alerts (audit_id, anomaly_score, alert_type, description, severity, status, created_at, report_id)
         SELECT a, sc, ty, de, sv, 'open', COALESCE(tm::timestamp, NOW()), $7
         FROM unnest($1::int[], $2::float8[], $3::text[], $4::text[], $5::text[], $6::text[])
           AS u(a, sc, ty, de, sv, tm)`,
        [
          alerts.map((a) => index.get(`${timeOf(a.timestamp)}|${a.entity_name}`) ?? null),
          alerts.map((a) => Math.min(1, Math.max(0, Number(a.final_score) || 0))),
          alerts.map((a) => clip(a.fired_rules?.[0]?.name ?? a.source ?? "ai detection", 50)),
          alerts.map(describeAlert),
          alerts.map((a) => severityOf(a.severity)),
          alerts.map((a) => timeOf(a.timestamp)),
          reportId
        ]
      );
    }

    return { id: reportId, logs_ingested: rows.length, alerts_ingested: alerts.length };
  });
};

export const fetchReports = async ({ limit, offset }) => {
  const result = await db.query(
    `SELECT id, report_name, generated_at, status, summary, risk_score, risk_level,
            (payload ->> 'events_processed')::int AS events_processed,
            payload -> 'ai_analysis' ->> 'ai_threat_classification' AS ai_classification,
            (payload -> 'ai_analysis' ->> 'ai_threat_score')::float AS ai_score,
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
    `SELECT id, report_name, generated_at, status, summary, risk_score, risk_level, payload
     FROM reports WHERE id = $1`,
    [id]
  );
  return result.rows[0] ?? null;
};
