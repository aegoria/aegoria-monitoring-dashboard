import cors from "cors";
import express from "express";

import { login, publicUser, requireAuth } from "./auth.js";
import config from "./config.js";
import db from "./db/db.js";
import { handle } from "./lib/http.js";
import { streamUpdates } from "./lib/live.js";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler.js";
import alertsRoutes from "./routes/alerts.js";
import dashboardRoutes from "./routes/dashboard.js";
import devicesRoutes from "./routes/devices.js";
import incidentsRoutes from "./routes/incidents.js";
import libraryRoutes from "./routes/library.js";
import logsRoutes from "./routes/logs.js";
import reportsRoutes from "./routes/reports.js";
import { fetchCoverage } from "./services/incidentService.js";
import { searchRoute } from "./services/searchService.js";
import { fetchSystem } from "./services/systemService.js";

const app = express();
app.disable("x-powered-by");
// queries here are plain names and values. the default parser also builds nested objects out of them,
// before anyone has signed in
app.set("query parser", "simple");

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
    methods: ["GET", "POST", "PATCH", "DELETE"]
  })
);
// reads its own body, and only after checking the token, so strangers cannot make the api parse 32mb
app.use("/reports", reportsRoutes);
app.use(express.json({ limit: "64kb" }));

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

app.use("/devices", requireAuth, devicesRoutes);
app.use("/logs", requireAuth, logsRoutes);
app.use("/alerts", requireAuth, alertsRoutes);
app.use("/incidents", requireAuth, incidentsRoutes);
app.use("/dashboard", requireAuth, dashboardRoutes);

app.get("/attack", requireAuth, handle(async (req, res) => res.json(await fetchCoverage())));
app.get("/search", requireAuth, handle(searchRoute));
app.get("/system", requireAuth, handle(async (req, res) => res.json(await fetchSystem())));
app.get("/live", requireAuth, streamUpdates);
app.use(requireAuth, libraryRoutes);

app.use(notFoundHandler);
app.use(errorHandler);

export default app;
