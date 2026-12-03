import cors from "cors";
import express from "express";

import { login, publicUser, requireAuth } from "./auth.js";
import config from "./config.js";
import db, { ensureReady } from "./db/db.js";
import { handle } from "./lib/http.js";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler.js";
import alertsRoutes from "./routes/alerts.js";
import dashboardRoutes from "./routes/dashboard.js";
import devicesRoutes from "./routes/devices.js";
import logsRoutes from "./routes/logs.js";
import reportsRoutes from "./routes/reports.js";

const app = express();
app.disable("x-powered-by");

// this is a json api: no framing, no sniffing, no caching of security data
app.use((req, res, next) => {
  res.set({
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-site"
  });
  next();
});

app.use(
  cors({
    origin: (origin, done) => done(null, !origin || config.corsOrigins.includes(origin)),
    allowedHeaders: ["Authorization", "Content-Type", "X-Aegoria-Token"],
    methods: ["GET", "POST", "PATCH"]
  })
);
app.use(express.json({ limit: config.bodyLimit }));

app.get("/", (req, res) => res.json({ service: "aegoria-dashboard-api", status: "ok" }));
app.get(
  "/health",
  handle(async (req, res) => {
    const database = await db.ping();
    res.status(database ? 200 : 503).json({ status: database ? "ok" : "degraded", database });
  })
);

app.post("/auth/login", handle(login));
app.get("/auth/me", requireAuth, (req, res) => res.json({ user: publicUser(), expires_at: new Date(req.user.exp * 1000) }));

app.use("/reports", reportsRoutes); // mixed: ingest token for post, session for reads
app.use("/devices", requireAuth, devicesRoutes);
app.use("/logs", requireAuth, logsRoutes);
app.use("/alerts", requireAuth, alertsRoutes);
app.use("/dashboard", requireAuth, dashboardRoutes);

app.use(notFoundHandler);
app.use(errorHandler);

const server = app.listen(config.port, config.host, () => {
  console.log(`[api] listening on http://${config.host}:${config.port}`);
  // warm the pool and apply the schema, failures are retried on the next request
  ensureReady().catch(() => {});
});

const shutdown = () => {
  server.close(() => db.end().finally(() => process.exit(0)));
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

export default app;
