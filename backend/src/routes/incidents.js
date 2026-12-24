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
import {
  addStep,
  decide,
  fetchInvestigation,
  markStep,
  startInvestigation,
  VERDICTS,
  writeReport
} from "../services/investigationService.js";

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
    const incident = await changeIncidentStatus(id, status, req.user.username);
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
    const incident = await addNote(id, body, req.user.username);
    if (!incident) throw notFound("incident");
    publish("incident", { incident_id: id });
    res.status(201).json(incident);
  })
);

// investigating: the checks, the checklist and the verdict
router.get(
  "/:id/investigation",
  handle(async (req, res) => {
    const found = await fetchInvestigation(parseId(req.params.id));
    if (!found) throw notFound("incident");
    res.json(found);
  })
);

router.post(
  "/:id/investigation",
  handle(async (req, res) => {
    const id = parseId(req.params.id);
    const found = await startInvestigation(id, req.user.username);
    if (!found) throw notFound("incident");
    publish("incident", { incident_id: id });
    res.json(found);
  })
);

router.post(
  "/:id/steps",
  handle(async (req, res) => {
    const id = parseId(req.params.id);
    const title = parseText(typeof req.body?.title === "string" ? req.body.title.replaceAll("\0", "") : undefined, "title", 300);
    if (!title) throw badRequest("title is required");
    const found = await addStep(id, title, req.user.username);
    if (!found) throw notFound("incident");
    publish("incident", { incident_id: id });
    res.status(201).json(found);
  })
);

router.patch(
  "/:id/steps/:step",
  handle(async (req, res) => {
    const id = parseId(req.params.id);
    if (typeof req.body?.done !== "boolean") throw badRequest("done must be true or false");
    const found = await markStep(id, parseId(req.params.step, "step"), req.body.done, req.user.username);
    if (!found) throw notFound("step");
    publish("incident", { incident_id: id });
    res.json(found);
  })
);

router.post(
  "/:id/verdict",
  handle(async (req, res) => {
    const id = parseId(req.params.id);
    const verdict = parseChoice(req.body?.verdict, "verdict", VERDICTS);
    if (!verdict) throw badRequest("verdict is required");
    const summary = parseText(typeof req.body?.summary === "string" ? req.body.summary.replaceAll("\0", "") : undefined, "summary", 2000);
    const found = await decide(id, verdict, summary, req.user.username);
    if (!found) throw notFound("incident");
    publish("incident", { incident_id: id });
    res.json(found);
  })
);

router.get(
  "/:id/report",
  handle(async (req, res) => {
    const id = parseId(req.params.id);
    const text = await writeReport(id);
    if (!text) throw notFound("incident");
    res.type("text/markdown; charset=utf-8");
    res.attachment(`incident-${id}.md`);
    res.send(text);
  })
);

export default router;
