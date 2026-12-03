import express from "express";

import { requireAuth, requireIngestToken } from "../auth.js";
import { fetchReportById, fetchReports, ingestReport } from "../services/reportService.js";
import { handle, notFound, parseId, parsePage } from "../lib/http.js";

const router = express.Router();

// written by the pipeline orchestrator, read by signed in analysts
router.post(
  "/",
  requireIngestToken,
  handle(async (req, res) => {
    res.status(201).json(await ingestReport(req.body));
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
