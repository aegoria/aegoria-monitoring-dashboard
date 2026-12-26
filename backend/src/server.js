import app from "./app.js";
import config from "./config.js";
import db, { ensureReady } from "./db/db.js";
import { closeStreams } from "./lib/live.js";
import { startSending } from "./services/webhookService.js";

const server = app.listen(config.port, config.host, () => {
  console.log(`[api] listening on http://${config.host}:${config.port}`);
  // warm the pool and apply the schema, failures are retried on the next request
  ensureReady().catch(() => {});
  startSending();
});

const shutdown = () => {
  closeStreams(); // open live streams would keep the server from ever closing
  server.close(() => db.end().finally(() => process.exit(0)));
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
