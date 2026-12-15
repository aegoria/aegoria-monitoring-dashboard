import db from "../db/db.js";

export const fetchDashboardSummary = async () => {
  const [totals, severity, latest] = await Promise.all([
    db.query(`
      SELECT (SELECT COUNT(DISTINCT machine_id)::int FROM audit_logs) AS devices,
             (SELECT COUNT(*)::int FROM audit_logs) AS events,
             (SELECT COUNT(*)::int FROM audit_logs
               WHERE event_time >= (SELECT MAX(event_time) FROM audit_logs) - INTERVAL '24 hours') AS events_last_day,
             (SELECT MAX(event_time) FROM audit_logs) AS last_event_at,
             (SELECT COUNT(*)::int FROM alerts WHERE status = 'open') AS open_alerts,
             (SELECT COUNT(*)::int FROM alerts) AS alerts,
             (SELECT COUNT(*)::int FROM incidents WHERE status IN ('open', 'investigating') AND NOT background) AS active_incidents,
             (SELECT COUNT(*)::int FROM incidents WHERE status IN ('open', 'investigating') AND background) AS background_incidents,
             (SELECT COUNT(*)::int FROM incidents) AS incidents,
             (SELECT COUNT(*)::int FROM reports WHERE payload IS NOT NULL) AS reports
    `),
    db.query(`
      SELECT severity, COUNT(*)::int AS n
      FROM alerts WHERE status <> 'resolved'
      GROUP BY severity
    `),
    db.query(`
      SELECT id, report_name, generated_at, status, risk_score, risk_level, summary,
             payload -> 'ai_analysis' ->> 'ai_threat_classification' AS ai_classification,
             (payload -> 'ai_analysis' ->> 'ai_threat_score')::float AS ai_score,
             (payload -> 'ai_analysis' ->> 'confidence_score')::float AS ai_confidence,
             payload -> 'ai_analysis' ->> 'primary_mitre_technique' AS mitre_technique,
             payload -> 'ai_analysis' ->> 'explanation' AS explanation,
             (payload ->> 'events_processed')::int AS events_processed,
             payload -> 'recommendations' AS recommendations,
             payload -> 'correlation_findings' AS correlation_findings
      FROM reports
      WHERE payload IS NOT NULL
      ORDER BY generated_at DESC NULLS LAST, id DESC
      LIMIT 1
    `)
  ]);

  const trend = await db.query(`
    SELECT id, generated_at, risk_score, risk_level FROM (
      SELECT id, generated_at, risk_score, risk_level FROM reports
      WHERE payload IS NOT NULL ORDER BY generated_at DESC NULLS LAST, id DESC LIMIT 30
    ) newest ORDER BY generated_at, id
  `);

  return {
    ...totals.rows[0],
    alerts_by_severity: Object.fromEntries(severity.rows.map((r) => [r.severity, r.n])),
    latest_report: latest.rows[0] ?? null,
    risk_trend: trend.rows
  };
};

// daily counts for the window ending at the newest event, so older datasets still chart
export const fetchDashboardActivity = async (days) => {
  const result = await db.query(
    `
    WITH bounds AS (
      SELECT date_trunc('day', COALESCE(MAX(event_time), NOW())) AS last_day FROM audit_logs
    ),
    series AS (
      SELECT generate_series(last_day - ($1::int - 1) * INTERVAL '1 day', last_day, INTERVAL '1 day') AS day
      FROM bounds
    )
    SELECT s.day,
           COUNT(l.id)::int AS total,
           COUNT(l.id) FILTER (WHERE lower(l.severity) IN ('high', 'critical'))::int AS elevated
    FROM series s
    LEFT JOIN audit_logs l ON date_trunc('day', l.event_time) = s.day
    GROUP BY s.day
    ORDER BY s.day
    `,
    [days]
  );
  return result.rows;
};
