import db from "../db/db.js";
import { Where } from "../lib/http.js";

// one projection for list and detail, event_message is parsed defensively in sql
const SELECT = `
  SELECT l.id,
         l.machine_id AS device_id,
         l.event_time AS timestamp,
         l.event_type,
         lower(COALESCE(l.severity, 'info')) AS severity,
         l.user_id,
         l.report_id,
         COALESCE(try_jsonb(l.event_message) ->> 'summary', l.event_message) AS summary,
         try_jsonb(l.event_message) -> 'details' AS details
  FROM audit_logs l
`;

const buildFilters = (filters) =>
  new Where()
    .add("l.machine_id = ?", filters.device)
    .add("l.event_type = ?", filters.eventType)
    .add("lower(l.severity) = ?", filters.severity)
    .add("l.event_time >= ?", filters.from)
    .add("l.event_time <= ?", filters.to)
    // a second scan of the same log finds the same events, which are stored once, under the first report
    .add(
      `(l.report_id = ? OR l.event_key IN (
         SELECT e ->> 'id' FROM reports r, jsonb_array_elements(r.payload #> '{attack_timeline,events}') e WHERE r.id = ?))`,
      filters.reportId
    )
    .add(
      "(position(lower(?) in lower(COALESCE(l.event_message, '') || ' ' || COALESCE(l.machine_id, '') || ' ' || COALESCE(l.event_type, ''))) > 0)",
      filters.q
    );

export const fetchLogs = async (filters, { limit, offset }) => {
  const where = buildFilters(filters);
  const total = await db.query(`SELECT COUNT(*)::int AS n FROM audit_logs l ${where.sql}`, where.values);
  const limitParam = where.next();
  const rows = await db.query(
    `${SELECT} ${where.sql} ORDER BY l.event_time DESC NULLS LAST, l.id DESC LIMIT ${limitParam} OFFSET $${where.values.length + 2}`,
    [...where.values, limit, offset]
  );
  return { items: rows.rows, total: total.rows[0].n, limit, offset };
};

export const fetchLogById = async (id) => {
  const result = await db.query(`${SELECT} WHERE l.id = $1`, [id]);
  return result.rows[0] ?? null;
};

// distinct values for filter controls
export const fetchLogFacets = async () => {
  const [types, devices] = await Promise.all([
    db.query(
      `SELECT event_type AS value, COUNT(*)::int AS count FROM audit_logs
       WHERE event_type IS NOT NULL GROUP BY event_type ORDER BY count DESC LIMIT 50`
    ),
    db.query(
      `SELECT machine_id AS value, COUNT(*)::int AS count FROM audit_logs
       WHERE machine_id IS NOT NULL GROUP BY machine_id ORDER BY machine_id LIMIT 500`
    )
  ]);
  return { event_types: types.rows, devices: devices.rows };
};
