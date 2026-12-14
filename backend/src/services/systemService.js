import config from "../config.js";
import db from "../db/db.js";

const ask = async (url) => {
  const started = performance.now();
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(2500) });
    const body = await response.json();
    return { up: response.ok, ms: Math.round(performance.now() - started), body };
  } catch {
    return { up: false, ms: null, body: null };
  }
};

// the other services only listen on localhost, so the browser asks about them through here.
// their urls come from the server's configuration, never from the request
export const fetchSystem = async () => {
  const [database, engine, stream, ai, model] = await Promise.all([
    db.ping(),
    ask(`${config.services.engine}/health`),
    ask(`${config.services.engine}/stream/status`),
    ask(`${config.services.ai}/health`),
    ask(`${config.services.ai}/model/status`)
  ]);
  return {
    database: { up: database },
    engine: { up: engine.up, ms: engine.ms, version: engine.body?.version ?? null, stream: stream.up ? stream.body : null },
    ai: { up: ai.up, ms: ai.ms, version: ai.body?.version ?? null, model: model.up ? model.body : null }
  };
};
