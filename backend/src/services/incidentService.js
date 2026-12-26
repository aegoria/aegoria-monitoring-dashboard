import db from "../db/db.js";
import { record } from "../db/record.js";
import { Where } from "../lib/http.js";
import { current, techniqueInfo } from "./caseService.js";

const ACTIVE = ["open", "investigating"];

const COLUMNS = `
  i.id, i.title, i.summary, i.severity, i.score, i.status, i.hosts, i.techniques,
  i.first_seen, i.last_seen, i.event_count, i.report_id, i.created_at, i.updated_at, i.background, i.source,
  i.assignee, i.investigation_started, i.verdict,
  COALESCE(i.payload -> 'tactics', '[]'::jsonb) AS tactics,
  COALESCE(i.payload -> 'source_ips', '[]'::jsonb) AS source_ips,
  COALESCE(i.payload -> 'users', '[]'::jsonb) AS users,
  i.payload -> 'ai' AS ai
`;

// attacks, or strangers who only guessed. most of the time the first is what matters
const KIND = { attacks: false, background: true };

export const fetchIncidents = async (filters, { limit, offset }) => {
  const kind = new Where().add("i.background = ?", KIND[filters.kind]).add("i.source IS NOT DISTINCT FROM ?", filters.source);
  const where = new Where()
    .add("i.background = ?", KIND[filters.kind])
    .add("i.source IS NOT DISTINCT FROM ?", filters.source)
    .add("i.severity = ?", filters.severity)
    .add("i.status = ANY(?::text[])", filters.status && (filters.status === "active" ? ACTIVE : [filters.status]))
    .add("? = ANY(i.hosts)", filters.device)
    .add("EXISTS (SELECT 1 FROM unnest(i.techniques) t WHERE t = ? OR t LIKE ? || '.%')", filters.technique)
    .add(
      "(position(lower(?) in lower(i.title || ' ' || COALESCE(i.summary, '') || ' ' || (i.payload ->> 'source_ips') || ' ' || (i.payload ->> 'users'))) > 0)",
      filters.q
    );
  const [total, counts, rows] = await Promise.all([
    db.query(`SELECT COUNT(*)::int AS n FROM incidents i ${where.sql}`, where.values),
    db.query(`SELECT status, COUNT(*)::int AS n FROM incidents i ${kind.sql} GROUP BY status`, kind.values),
    db.query(
      `SELECT ${COLUMNS} FROM incidents i ${where.sql}
       ORDER BY CASE i.status WHEN 'open' THEN 0 WHEN 'investigating' THEN 0 ELSE 1 END,
                i.score DESC, i.last_seen DESC NULLS LAST, i.id DESC
       LIMIT ${where.next()} OFFSET $${where.values.length + 2}`,
      [...where.values, limit, offset]
    )
  ]);
  return {
    items: rows.rows,
    total: total.rows[0].n,
    limit,
    offset,
    by_status: Object.fromEntries(counts.rows.map((r) => [r.status, r.n]))
  };
};

export const fetchIncidentById = async (id) => {
  const { rows } = await db.query(
    `SELECT ${COLUMNS},
            COALESCE(i.payload -> 'findings', '[]'::jsonb) AS findings,
            COALESCE(i.payload -> 'recommendations', '[]'::jsonb) AS recommendations
     FROM incidents i WHERE i.id = $1`,
    [id]
  );
  if (!rows[0]) return null;
  const incident = rows[0];
  const keys = [...new Set(incident.findings.flatMap((f) => f.event_ids ?? []))];
  const [events, alerts, notes] = await Promise.all([
    db.query(
      `SELECT l.id, l.event_key, l.machine_id AS device_id, l.event_time AS timestamp, l.event_type,
              lower(COALESCE(l.severity, 'info')) AS severity,
              try_jsonb(l.event_message) ->> 'summary' AS summary,
              try_jsonb(l.event_message) -> 'details' AS details
       FROM audit_logs l WHERE l.event_key = ANY($1::text[])
       ORDER BY l.event_time NULLS LAST, l.id LIMIT 500`,
      [keys]
    ),
    db.query(
      `SELECT id, alert_type AS title, severity, status, anomaly_score AS score, description, created_at, payload
       FROM alerts WHERE incident_id = $1 ORDER BY created_at, id`,
      [id]
    ),
    db.query(
      "SELECT id, kind, author, body, created_at FROM incident_notes WHERE incident_id = $1 ORDER BY id",
      [id]
    )
  ]);
  return { ...incident, events: events.rows, alerts: alerts.rows, notes: notes.rows };
};

export const changeIncidentStatus = async (id, status, by) => {
  const found = await db.transaction(async (client) => {
    const { rows } = await client.query("SELECT status FROM incidents WHERE id = $1 FOR UPDATE", [id]);
    if (!rows[0]) return false;
    if (rows[0].status === status) return true;
    // a verdict belongs to a closed incident. reopening it means the question is open again
    await client.query(
      "UPDATE incidents SET status = $2::varchar, verdict = CASE WHEN $2::varchar IN ('open', 'investigating') THEN NULL ELSE verdict END, updated_at = NOW() WHERE id = $1",
      [id, status]
    );
    await client.query(
      "INSERT INTO incident_notes (incident_id, kind, author, body) VALUES ($1, 'status', $2, $3)",
      [id, by.username, `${rows[0].status} to ${status}`]
    );
    // closing the incident closes the alerts it is made of. nobody should have to click through them
    if (!ACTIVE.includes(status)) {
      await client.query(
        "UPDATE alerts SET status = 'resolved', updated_at = NOW() WHERE incident_id = $1 AND status <> 'resolved'",
        [id]
      );
    }
    await record(client, by, "incidents", `set incident ${id} from ${rows[0].status} to ${status}`);
    return true;
  });
  return found ? fetchIncidentById(id) : null;
};

export const addNote = async (id, body, by) => {
  const found = await db.transaction(async (client) => {
    const { rowCount } = await client.query(
      `INSERT INTO incident_notes (incident_id, kind, author, body)
       SELECT id, 'note', $2, $3 FROM incidents WHERE id = $1`,
      [id, by.username, body]
    );
    if (rowCount) await record(client, by, "incidents", `noted on incident ${id}: ${body}`);
    return rowCount > 0;
  });
  return found ? fetchIncidentById(id) : null;
};

// every technique seen so far, for the att&ck matrix. names and stages follow the att&ck release we
// ship, so techniques that att&ck has renumbered since an incident was stored land in the right place
export const fetchCoverage = async () => {
  const merged = new Map();
  for (const row of await coverageRows()) {
    const id = current(row.technique);
    const info = techniqueInfo(id);
    const tactic = info && !info.tactics.includes(row.tactic) ? info.tactics[0] : row.tactic;
    const key = `${id}/${tactic}`;
    const known = merged.get(key);
    if (!known) {
      merged.set(key, { ...row, technique: id, name: info?.name ?? row.name, tactic });
      continue;
    }
    known.incidents += row.incidents;
    known.active += row.active;
    known.events += row.events;
    if (SEVERITY_ORDER.indexOf(row.severity) < SEVERITY_ORDER.indexOf(known.severity)) known.severity = row.severity;
    if (row.last_seen > known.last_seen) known.last_seen = row.last_seen;
  }
  return [...merged.values()].sort((a, b) => b.incidents - a.incidents || a.technique.localeCompare(b.technique));
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

const coverageRows = async () => {
  const { rows } = await db.query(`
    SELECT f ->> 'technique' AS technique,
           MAX(f ->> 'technique_name') AS name,
           f ->> 'tactic' AS tactic,
           COUNT(DISTINCT i.id)::int AS incidents,
           COUNT(DISTINCT i.id) FILTER (WHERE i.status IN ('open', 'investigating'))::int AS active,
           COALESCE(SUM((f ->> 'count')::int), 0)::int AS events,
           (array_agg(f ->> 'severity' ORDER BY array_position(
             ARRAY['critical', 'high', 'medium', 'low', 'info'], f ->> 'severity')))[1] AS severity,
           MAX(i.last_seen) AS last_seen
    FROM incidents i, jsonb_array_elements(i.payload -> 'findings') f
    WHERE i.status <> 'dismissed' AND f ->> 'technique' IS NOT NULL
    GROUP BY f ->> 'technique', f ->> 'tactic'
    ORDER BY incidents DESC, technique
  `);
  return rows;
};
