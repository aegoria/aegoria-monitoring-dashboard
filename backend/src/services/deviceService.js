import db from "../db/db.js";

// devices are derived from audit logs: one row per machine_id, with the most common
// hostname and os seen for it, activity counts and open alerts
const QUERY = `
  WITH parsed AS (
    SELECT machine_id, event_time, lower(COALESCE(severity, 'info')) AS severity,
           try_jsonb(event_message) -> 'details' AS d
    FROM audit_logs
    WHERE machine_id IS NOT NULL
  ),
  open_alerts AS (
    SELECT COALESCE(a.machine_id, l.machine_id) AS machine_id, COUNT(*)::int AS n
    FROM alerts a LEFT JOIN audit_logs l ON l.id = a.audit_id
    WHERE a.status = 'open'
    GROUP BY 1
  ),
  active AS (
    SELECT h AS machine_id, COUNT(*)::int AS n
    FROM incidents, unnest(hosts) h
    WHERE status IN ('open', 'investigating')
    GROUP BY h
  )
  SELECT p.machine_id AS id,
         mode() WITHIN GROUP (ORDER BY p.d ->> 'hostname') AS hostname,
         COALESCE(mode() WITHIN GROUP (ORDER BY p.d ->> 'os_type'), 'unknown') AS os_type,
         (array_agg(p.d ->> 'source_ip' ORDER BY p.event_time DESC)
            FILTER (WHERE p.d ->> 'source_ip' IS NOT NULL))[1] AS last_ip,
         COUNT(*)::int AS event_count,
         COUNT(*) FILTER (WHERE p.severity IN ('high', 'critical'))::int AS high_events,
         COALESCE(MAX(o.n), 0)::int AS open_alerts,
         COALESCE(MAX(c.n), 0)::int AS active_incidents,
         MIN(p.event_time) AS first_seen,
         MAX(p.event_time) AS last_seen
  FROM parsed p
  LEFT JOIN open_alerts o ON o.machine_id = p.machine_id
  LEFT JOIN active c ON c.machine_id = p.machine_id
  %WHERE%
  GROUP BY p.machine_id
  ORDER BY active_incidents DESC, open_alerts DESC, last_seen DESC NULLS LAST
`;

export const fetchDevices = async () => {
  const result = await db.query(QUERY.replace("%WHERE%", ""));
  return result.rows;
};

export const fetchDeviceById = async (id) => {
  const result = await db.query(QUERY.replace("%WHERE%", "WHERE p.machine_id = $1"), [id]);
  return result.rows[0] ?? null;
};
