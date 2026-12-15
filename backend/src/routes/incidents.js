import express from "express";

import { addNote, changeIncidentStatus, fetchIncidentById, fetchIncidents } from "../services/incidentService.js";
import {
  badRequest,
  handle,
  INCIDENT_STATUSES,
  notFound,
  parseChoice,
  parseId,
  parsePage,
  parseText,
  SEVERITIES
} from "../lib/http.js";
import { publish } from "../lib/live.js";
import { briefTechnique, similarCases } from "../services/caseService.js";

const router = express.Router();

router.get(
  "/",
  handle(async (req, res) => {
    const filters = {
      severity: parseChoice(req.query.severity, "severity", SEVERITIES),
      // "active" is what still needs work: open and investigating
      status: parseChoice(req.query.status, "status", [...INCIDENT_STATUSES, "active"]),
      device: parseText(req.query.device, "device", 50),
      technique: parseText(req.query.technique, "technique", 20),
      kind: parseChoice(req.query.kind, "kind", ["attacks", "background"]),
      source: parseText(req.query.source, "source", 40),
      q: parseText(req.query.q, "q", 120)
    };
    res.json(await fetchIncidents(filters, parsePage(req.query)));
  })
);

router.get(
  "/:id",
  handle(async (req, res) => {
    const incident = await fetchIncidentById(parseId(req.params.id));
    if (!incident) throw notFound("incident");
    res.json({
      ...incident,
      // real, published attacks that used the same techniques, and what att&ck says about each one
      similar_cases: similarCases(incident.techniques),
      technique_info: Object.fromEntries(incident.techniques.map((t) => [t, briefTechnique(t)]))
    });
  })
);

router.patch(
  "/:id/status",
  handle(async (req, res) => {
    const id = parseId(req.params.id);
    const status = parseChoice(req.body?.status, "status", INCIDENT_STATUSES);
    if (!status) throw badRequest("status is required");
    const incident = await changeIncidentStatus(id, status, req.user.sub);
    if (!incident) throw notFound("incident");
    publish("incident", { incident_id: id });
    res.json(incident);
  })
);

router.post(
  "/:id/notes",
  handle(async (req, res) => {
    const id = parseId(req.params.id);
    if (typeof req.body?.body !== "string") throw badRequest("body is required");
    const body = parseText(req.body.body.replaceAll("\0", ""), "body", 4000);
    if (!body) throw badRequest("body is required");
    const incident = await addNote(id, body, req.user.sub);
    if (!incident) throw notFound("incident");
    publish("incident", { incident_id: id });
    res.status(201).json(incident);
  })
);

export default router;
