// loads database/seed_data.sql (sample devices, logs and alerts), then re-applies the
// schema so the legacy seed rows are normalized. usage: npm run db:seed
import db, { runSqlFile } from "../src/db/db.js";

try {
  await db.query("SELECT 1");
  await runSqlFile("seed_data.sql");
  await runSqlFile("schema.sql");
  const { rows } = await db.query(
    "SELECT (SELECT COUNT(*) FROM audit_logs)::int AS logs, (SELECT COUNT(*) FROM alerts)::int AS alerts"
  );
  console.log(`[seed] loaded ${rows[0].logs} logs and ${rows[0].alerts} alerts`);
} catch (err) {
  console.error(`[seed] failed: ${err.message}`);
  process.exitCode = 1;
} finally {
  await db.end();
}
