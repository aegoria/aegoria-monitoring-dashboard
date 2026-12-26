import express from "express";

import { changeAlertStatus, fetchAlertById, fetchAlerts } from "../services/alertService.js";
import {
  ALERT_STATUSES,
  badRequest,
  handle,
  notFound,
  parseChoice,
  parseId,
  parsePage,
  parseText,
  SEVERITIES
} from "../lib/http.js";
import { publish } from "../lib/live.js";

const router = express.Router();

router.get(
  "/",
  handle(async (req, res) => {
    const filters = {
      severity: parseChoice(req.query.severity, "severity", SEVERITIES),
      status: parseChoice(req.query.status, "status", ALERT_STATUSES),
      device: parseText(req.query.device, "device", 50),
      reportId: req.query.report_id ? parseId(req.query.report_id, "report_id") : undefined,
      q: parseText(req.query.q, "q", 120)
    };
    res.json(await fetchAlerts(filters, parsePage(req.query)));
  })
);

router.get(
  "/:id",
  handle(async (req, res) => {
    const alert = await fetchAlertById(parseId(req.params.id));
    if (!alert) throw notFound("alert");
    res.json(alert);
  })
);

router.patch(
  "/:id/status",
  handle(async (req, res) => {
    const id = parseId(req.params.id);
    const status = parseChoice(req.body?.status, "status", ALERT_STATUSES);
    if (!status) throw badRequest("status is required");
    const alert = await changeAlertStatus(id, status, req.user);
    if (!alert) throw notFound("alert");
    publish("alert", { alert_id: id });
    res.json(alert);
  })
);

export default router;
