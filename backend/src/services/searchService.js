import db from "../db/db.js";
import { parseText } from "../lib/http.js";
import { listCases, listGroups } from "./caseService.js";

// a few of everything, for the console's quick search
export const searchRoute = async (req, res) => {
  const q = parseText(req.query.q, "q", 120);
  if (!q) return res.json([]);
  const { rows } = await db.query(
    `(SELECT 'incident' AS kind, id::text, title, severity AS hint FROM incidents
      WHERE position(lower($1) in lower(title || ' ' || COALESCE(summary, '') || ' ' || (payload ->> 'source_ips') || ' ' || (payload ->> 'users'))) > 0
      ORDER BY (status IN ('open', 'investigating')) DESC, score DESC LIMIT 6)
     UNION ALL
     (SELECT 'device', machine_id, COALESCE(MAX(try_jsonb(event_message) -> 'details' ->> 'hostname'), machine_id), COUNT(*)::text || ' events'
      FROM audit_logs WHERE position(lower($1) in lower(machine_id)) > 0
      GROUP BY machine_id ORDER BY COUNT(*) DESC LIMIT 5)
     UNION ALL
     (SELECT 'alert', id::text, alert_type, severity FROM alerts
      WHERE position(lower($1) in lower(COALESCE(alert_type, '') || ' ' || COALESCE(description, ''))) > 0
      ORDER BY (status = 'open') DESC, created_at DESC LIMIT 5)
     UNION ALL
     (SELECT 'address', source_ip, source_ip, COUNT(*)::text || ' events' FROM audit_logs
      WHERE source_ip IS NOT NULL AND position($1 in source_ip) > 0
      GROUP BY source_ip ORDER BY COUNT(*) DESC LIMIT 5)`,
    [q]
  );
  const cases = (await listCases({ q })).items
    .slice(0, 4)
    .map((c) => ({ kind: "case", id: c.id, title: c.name, hint: c.first_seen?.slice(0, 4) ?? "" }));
  const groups = (await listGroups({ q })).items
    .slice(0, 3)
    .map((g) => ({ kind: "group", id: g.id, title: g.name, hint: g.aliases.slice(0, 2).join(", ") }));
  return res.json([...rows, ...cases, ...groups]);
};
