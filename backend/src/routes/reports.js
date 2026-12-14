import express from "express";

import { requireAuth, requireIngestToken } from "../auth.js";
import config from "../config.js";
import { fetchReportById, fetchReports, ingestReport } from "../services/reportService.js";
import { handle, notFound, parseId, parsePage } from "../lib/http.js";
import { publish } from "../lib/live.js";

const router = express.Router();

// postgres stores neither zero bytes nor broken unicode, and log lines can contain both. one such
// line must not be able to keep a whole report out of the database
const storable = (key, value) =>
  typeof value === "string" ? value.replaceAll("\0", "").toWellFormed() : value;

// written by the pipeline orchestrator, read by signed in analysts
router.post(
  "/",
  requireIngestToken,
  express.json({ limit: config.bodyLimit, reviver: storable }),
  handle(async (req, res) => {
    const result = await ingestReport(req.body);
    if (result.stored) publish("report", { report_id: result.id });
    res.status(result.created ? 201 : 200).json(result);
  })
);

router.get(
  "/",
  requireAuth,
  handle(async (req, res) => {
    res.json(await fetchReports(parsePage(req.query, { defaultLimit: 25, maxLimit: 100 })));
  })
);

router.get(
  "/:id",
  requireAuth,
  handle(async (req, res) => {
    const report = await fetchReportById(parseId(req.params.id));
    if (!report) throw notFound("report");
    res.json(report);
  })
);

export default router;
