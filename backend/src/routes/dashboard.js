import express from "express";

import { fetchDashboardActivity, fetchDashboardSummary } from "../services/dashboardService.js";
import { badRequest, handle } from "../lib/http.js";

const router = express.Router();

router.get(
  "/summary",
  handle(async (req, res) => {
    res.json(await fetchDashboardSummary());
  })
);

router.get(
  "/activity",
  handle(async (req, res) => {
    const days = req.query.days === undefined ? 14 : Number(req.query.days);
    if (!Number.isInteger(days) || days < 1 || days > 90) throw badRequest("days must be between 1 and 90");
    res.json(await fetchDashboardActivity(days));
  })
);

export default router;
