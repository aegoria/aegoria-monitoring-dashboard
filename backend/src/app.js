import cors from "cors";
import express from "express";

import { atLeast, requireAuth } from "./auth.js";
import config from "./config.js";
import db from "./db/db.js";
import { badRequest, handle, readJson } from "./lib/http.js";
import { streamUpdates } from "./lib/live.js";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler.js";
import { accounts, record } from "./routes/accounts.js";
import alertsRoutes from "./routes/alerts.js";
import authRoutes from "./routes/auth.js";
import dashboardRoutes from "./routes/dashboard.js";
import devicesRoutes from "./routes/devices.js";
import incidentsRoutes from "./routes/incidents.js";
import libraryRoutes from "./routes/library.js";
import logsRoutes from "./routes/logs.js";
import reportsRoutes from "./routes/reports.js";
import webhooksRoutes from "./routes/webhooks.js";
import { fetchCoverage } from "./services/incidentService.js";
import { searchRoute } from "./services/searchService.js";
import { fetchSystem } from "./services/systemService.js";

const app = express();
app.disable("x-powered-by");
// queries here are plain names and values. the default parser also builds nested objects out of them,
// before anyone has signed in
app.set("query parser", "simple");
app.set("trust proxy", config.trustProxy.length > 0 && config.trustProxy);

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

// no name or address has a zero byte in it, and postgres stops at one
app.use((req, res, next) => next(req.url.includes("%00") ? badRequest("a zero byte is not text") : undefined));

app.use(
  cors({
    origin: (origin, done) => done(null, !origin || config.corsOrigins.includes(origin)),
    allowedHeaders: ["Authorization", "Content-Type", "X-Aegoria-Token"],
    methods: ["GET", "POST", "PATCH", "DELETE"]
  })
);
// reads its own body, and only after checking the token, so strangers cannot make the api parse 32mb
app.use("/reports", reportsRoutes);
app.use(readJson("64kb"));

app.get("/", (req, res) => res.json({ service: "aegoria-dashboard-api", status: "ok" }));
app.get(
  "/health",
  handle(async (req, res) => {
    const database = await db.ping();
    res.status(database ? 200 : 503).json({ status: database ? "ok" : "degraded", database });
  })
);

app.use("/auth", authRoutes);

// from here on everybody is signed in, and whatever changes something takes an analyst
app.use(requireAuth);
app.use((req, res, next) => (["GET", "HEAD"].includes(req.method) ? next() : atLeast("analyst")(req, res, next)));

app.use("/accounts", atLeast("admin"), accounts);
app.use("/record", atLeast("admin"), record);
app.use("/webhooks", atLeast("admin"), webhooksRoutes);
app.use("/devices", devicesRoutes);
app.use("/logs", logsRoutes);
app.use("/alerts", alertsRoutes);
app.use("/incidents", incidentsRoutes);
app.use("/dashboard", dashboardRoutes);

app.get("/attack", handle(async (req, res) => res.json(await fetchCoverage())));
app.get("/search", handle(searchRoute));
app.get("/system", handle(async (req, res) => res.json(await fetchSystem())));
app.get("/live", streamUpdates);
app.use(libraryRoutes);

app.use(notFoundHandler);
app.use(errorHandler);

export default app;
