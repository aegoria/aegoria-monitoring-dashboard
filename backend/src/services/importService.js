// logs from other machines, brought in with ./aegoria import. they are kept apart from what this
// system saw itself, and can be removed again without touching anything else
import db from "../db/db.js";
import { record } from "../db/record.js";

export const fetchImports = async () => {
  const { rows } = await db.query(`
    SELECT r.source,
           COUNT(*)::int AS reports,
           MAX(r.generated_at) AS imported_at,
           (SELECT COUNT(*)::int FROM incidents i WHERE i.source = r.source) AS incidents,
           (SELECT COUNT(*)::int FROM audit_logs l WHERE l.report_id = ANY(array_agg(r.id))) AS events,
           (SELECT MIN(first_seen) FROM incidents i WHERE i.source = r.source) AS first_seen,
           (SELECT MAX(last_seen) FROM incidents i WHERE i.source = r.source) AS last_seen
    FROM reports r WHERE r.source IS NOT NULL
    GROUP BY r.source ORDER BY imported_at DESC
  `);
  return rows;
};

// events and alerts belong to their report and go with it
export const removeImport = (source, by) =>
  db.transaction(async (client) => {
    await client.query("SELECT pg_advisory_xact_lock(7270014)");
    const incidents = await client.query("DELETE FROM incidents WHERE source = $1", [source]);
    const reports = await client.query("DELETE FROM reports WHERE source = $1", [source]);
    if (reports.rowCount + incidents.rowCount > 0) {
      await record(client, by, "imports", `removed the import ${source}: ${incidents.rowCount} incidents, ${reports.rowCount} reports`);
    }
    return { source, reports: reports.rowCount, incidents: incidents.rowCount };
  });
