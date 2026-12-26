import config from "../config.js";
import db from "../db/db.js";

const ask = async (url) => {
  const started = performance.now();
  try {
    const response = await fetch(url, {
      headers: config.serviceToken ? { Authorization: `Bearer ${config.serviceToken}` } : {},
      redirect: "error",
      signal: AbortSignal.timeout(2500)
    });
    const body = await response.json();
    const refused = [401, 403].includes(response.status) ? String(body.error ?? body.detail ?? "it gave no reason").slice(0, 300) : null;
    return { up: response.ok, ms: Math.round(performance.now() - started), body, refused };
  } catch {
    return { up: false, ms: null, body: null, refused: null };
  }
};

// how much each log brings in, as the newest report of this system says. older engines do not say it
const newestLogs = async () => {
  const { rows } = await db.query(
    `SELECT payload -> 'logs' AS logs, generated_at AS at FROM reports
     WHERE source IS NULL AND jsonb_typeof(payload -> 'logs') = 'array'
     ORDER BY generated_at DESC NULLS LAST, id DESC LIMIT 1`
  );
  if (!rows[0]) return null;
  const number = (value) => Math.max(0, Math.round(Number(value) || 0));
  const items = rows[0].logs.filter((log) => typeof log?.path === "string").slice(0, 100).map((log) => ({
    path: log.path.slice(0, 300), lines: number(log.lines), events: number(log.events), events_per_day: number(log.events_per_day)
  }));
  return { at: rows[0].at, items };
};

// the other services only listen on localhost, so the browser asks about them through here.
// their urls come from the server's configuration, never from the request
export const fetchSystem = async () => {
  const [[database, logs], engine, stream, ai, model] = await Promise.all([
    db.ping().then(async (up) => [up, up ? await newestLogs() : null]),
    ask(`${config.services.engine}/health`),
    ask(`${config.services.engine}/stream/status`),
    ask(`${config.services.ai}/health`),
    ask(`${config.services.ai}/model/status`)
  ]);
  return {
    database: { up: database },
    logs,
    engine: { up: engine.up, ms: engine.ms, version: engine.body?.version ?? null, stream: stream.up ? stream.body : null, refused: stream.refused },
    ai: { up: ai.up, ms: ai.ms, version: ai.body?.version ?? null, model: model.up ? model.body : null, refused: model.refused }
  };
};
