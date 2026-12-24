import db from "../db/db.js";
import { record } from "../db/record.js";
import { Where } from "../lib/http.js";

// left join: pipeline alerts may not map to a single log line
const SELECT = `
  SELECT a.id,
         a.alert_type AS title,
         a.severity,
         a.status,
         a.anomaly_score AS score,
         a.description,
         a.created_at,
         a.updated_at,
         a.audit_id,
         a.report_id,
         a.incident_id,
         i.title AS incident_title,
         a.payload AS analysis,
         COALESCE(a.machine_id, l.machine_id) AS device_id,
         try_jsonb(l.event_message) -> 'details' AS details
  FROM alerts a
  LEFT JOIN audit_logs l ON l.id = a.audit_id
  LEFT JOIN incidents i ON i.id = a.incident_id
`;

const buildFilters = (filters) =>
  new Where()
    .add("a.severity = ?", filters.severity)
    .add("a.status = ?", filters.status)
    .add("COALESCE(a.machine_id, l.machine_id) = ?", filters.device)
    .add(
      `(a.report_id = ? OR a.alert_key IN (
         SELECT e ->> 'alert_id' FROM reports r, jsonb_array_elements(r.payload #> '{ai_analysis,alerts}') e WHERE r.id = ?))`,
      filters.reportId
    )
    .add(
      "(position(lower(?) in lower(COALESCE(a.description, '') || ' ' || COALESCE(a.alert_type, ''))) > 0)",
      filters.q
    );

export const fetchAlerts = async (filters, { limit, offset }) => {
  const where = buildFilters(filters);
  const from = "FROM alerts a LEFT JOIN audit_logs l ON l.id = a.audit_id";
  const [total, counts] = await Promise.all([
    db.query(`SELECT COUNT(*)::int AS n ${from} ${where.sql}`, where.values),
    db.query(`SELECT status, COUNT(*)::int AS n FROM alerts GROUP BY status`)
  ]);
  const rows = await db.query(
    `${SELECT} ${where.sql}
     ORDER BY CASE a.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,
              array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], a.severity::text),
              a.created_at DESC NULLS LAST, a.id DESC
     LIMIT ${where.next()} OFFSET $${where.values.length + 2}`,
    [...where.values, limit, offset]
  );
  const byStatus = Object.fromEntries(counts.rows.map((r) => [r.status, r.n]));
  return { items: rows.rows, total: total.rows[0].n, limit, offset, by_status: byStatus };
};

export const fetchAlertById = async (id) => {
  const result = await db.query(`${SELECT} WHERE a.id = $1`, [id]);
  return result.rows[0] ?? null;
};

export const changeAlertStatus = async (id, status, by) => {
  const found = await db.transaction(async (client) => {
    const { rows } = await client.query("SELECT status FROM alerts WHERE id = $1 FOR UPDATE", [id]);
    if (!rows[0]) return false;
    if (rows[0].status === status) return true;
    await client.query("UPDATE alerts SET status = $2, updated_at = NOW() WHERE id = $1", [id, status]);
    await record(client, by, "alerts", `set alert ${id} from ${rows[0].status} to ${status}`);
    return true;
  });
  return found ? fetchAlertById(id) : null;
};
