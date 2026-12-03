import express from "express";

import { fetchLogById, fetchLogFacets, fetchLogs } from "../services/logService.js";
import { handle, notFound, parseChoice, parseDate, parseId, parsePage, parseText, SEVERITIES } from "../lib/http.js";

const router = express.Router();

router.get(
  "/",
  handle(async (req, res) => {
    const filters = {
      device: parseText(req.query.device, "device", 50),
      eventType: parseText(req.query.event_type, "event_type", 100),
      severity: parseChoice(req.query.severity, "severity", SEVERITIES),
      from: parseDate(req.query.from, "from"),
      to: parseDate(req.query.to, "to"),
      reportId: req.query.report_id ? parseId(req.query.report_id, "report_id") : undefined,
      q: parseText(req.query.q, "q", 120)
    };
    res.json(await fetchLogs(filters, parsePage(req.query)));
  })
);

router.get(
  "/facets",
  handle(async (req, res) => {
    res.json(await fetchLogFacets());
  })
);

router.get(
  "/:id",
  handle(async (req, res) => {
    const log = await fetchLogById(parseId(req.params.id));
    if (!log) throw notFound("log");
    res.json(log);
  })
);

export default router;
