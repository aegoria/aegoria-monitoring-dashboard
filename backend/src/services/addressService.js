// the addresses that logged in, or tried to: who they are to us, from what the logs say
import net from "node:net";

import db from "../db/db.js";

const STATS = `
  COUNT(*)::int AS events,
  COUNT(*) FILTER (WHERE outcome = 'failure')::int AS failures,
  COUNT(*) FILTER (WHERE outcome = 'success')::int AS successes,
  COUNT(DISTINCT username)::int AS accounts,
  (array_agg(DISTINCT machine_id))[1:5] AS hosts,
  MIN(event_time) AS first_seen,
  MAX(event_time) AS last_seen
`;

export const fetchAddresses = async ({ q, got_in }, { limit, offset }) => {
  const { rows } = await db.query(
    `WITH a AS (
       SELECT source_ip AS ip, ${STATS} FROM audit_logs
       WHERE source_ip IS NOT NULL AND ($1::text IS NULL OR position($1 in source_ip) > 0)
       GROUP BY source_ip
     )
     SELECT a.*,
            (SELECT COUNT(*)::int FROM incidents i WHERE i.payload -> 'source_ips' ? a.ip) AS incidents,
            COUNT(*) OVER ()::int AS total
     FROM a
     WHERE NOT $2::boolean OR a.successes > 0
     ORDER BY a.successes > 0 DESC, a.events DESC, a.ip
     LIMIT $3 OFFSET $4`,
    [q ?? null, got_in === true, limit, offset]
  );
  const total = rows[0]?.total ?? 0;
  return { items: rows.map(({ total: _t, ...row }) => row), total, limit, offset };
};

export const fetchAddress = async (ip) => {
  const { rows } = await db.query(`SELECT $1::text AS ip, ${STATS} FROM audit_logs WHERE source_ip = $1`, [ip]);
  if (!rows[0] || rows[0].events === 0) return null;
  const [accounts, days, incidents, recent] = await Promise.all([
    db.query(
      `SELECT username, COUNT(*)::int AS attempts, COUNT(*) FILTER (WHERE outcome = 'success')::int AS successes
       FROM audit_logs WHERE source_ip = $1 AND username IS NOT NULL
       GROUP BY username ORDER BY successes DESC, attempts DESC, username LIMIT 30`,
      [ip]
    ),
    db.query(
      `SELECT date_trunc('day', event_time) AS day, COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE outcome = 'failure')::int AS failures
       FROM audit_logs WHERE source_ip = $1 AND event_time IS NOT NULL
       GROUP BY 1 ORDER BY 1`,
      [ip]
    ),
    db.query(
      `SELECT id, title, severity, score, status, background, first_seen, last_seen
       FROM incidents WHERE payload -> 'source_ips' ? $1 ORDER BY score DESC, last_seen DESC LIMIT 50`,
      [ip]
    ),
    db.query(
      `SELECT id, machine_id AS device_id, event_time AS timestamp, event_type, lower(COALESCE(severity, 'info')) AS severity,
              username, outcome, try_jsonb(event_message) ->> 'summary' AS summary,
              try_jsonb(event_message) -> 'details' ->> 'raw_log' AS raw_log
       FROM audit_logs WHERE source_ip = $1 ORDER BY event_time DESC NULLS LAST, id DESC LIMIT 100`,
      [ip]
    )
  ]);
  return { ...rows[0], account_names: accounts.rows, days: days.rows, incidents: incidents.rows, recent: recent.rows };
};

export const blocklist = async (failures) => {
  const { rows } = await db.query(
    `WITH tried AS (
       SELECT source_ip AS ip, COUNT(*) FILTER (WHERE outcome = 'failure')::int AS failures,
              COUNT(*) FILTER (WHERE outcome = 'success')::int AS successes
       FROM audit_logs WHERE source_ip IS NOT NULL GROUP BY source_ip
     ),
     real AS (
       SELECT DISTINCT jsonb_array_elements_text(payload -> 'source_ips') AS ip FROM incidents WHERE verdict = 'attack'
     )
     SELECT ip, 'part of an incident judged a real attack' AS reason, 0 AS rank FROM real
     UNION ALL
     SELECT ip, failures || ' failed logins, never got in', 1 FROM tried
     WHERE failures >= $1 AND successes = 0 AND ip NOT IN (SELECT ip FROM real)
     ORDER BY rank, ip`,
    [failures]
  );
  // some programs log a name instead of an address, and a firewall refuses the whole list for one of those
  return rows.filter((row) => net.isIP(row.ip));
};
