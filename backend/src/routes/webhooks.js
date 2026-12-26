// where new incidents are announced. app.js lets only admins in here
import express from "express";

import { badRequest, handle, parseChoice, parseId, parseText } from "../lib/http.js";
import {
  addWebhook,
  changeWebhook,
  fetchMessages,
  fetchWebhooks,
  FORMATS,
  LEVELS,
  removeWebhook,
  testWebhook
} from "../services/webhookService.js";

const router = express.Router();

router.get("/", handle(async (req, res) => res.json(await fetchWebhooks())));

router.post(
  "/",
  handle(async (req, res) => {
    const { name, address, format, min_severity: level } = req.body ?? {};
    const text = typeof name === "string" ? name.replace(/\s+/g, " ").trim() : "";
    if (!text || text.length > 60 || /\p{C}/u.test(text)) throw badRequest("name must have 1 to 60 characters");
    const url = parseText(typeof address === "string" ? address : undefined, "address", 2000);
    if (!url) throw badRequest("address is required");
    const added = await addWebhook(req.user, {
      name: text,
      address: url,
      format: parseChoice(format, "format", FORMATS) ?? "json",
      min_severity: parseChoice(level, "min_severity", LEVELS) ?? "high"
    });
    res.status(201).json(added);
  })
);

router.patch(
  "/:id",
  handle(async (req, res) => {
    const { paused, min_severity: level } = req.body ?? {};
    if (paused !== undefined && typeof paused !== "boolean") throw badRequest("paused must be true or false");
    const changes = { paused, min_severity: parseChoice(level, "min_severity", LEVELS) };
    res.json(await changeWebhook(req.user, parseId(req.params.id), changes));
  })
);

router.delete(
  "/:id",
  handle(async (req, res) => {
    await removeWebhook(req.user, parseId(req.params.id));
    res.json({ removed: true });
  })
);

router.post("/:id/test", handle(async (req, res) => res.json(await testWebhook(req.user, parseId(req.params.id)))));
router.get("/:id/messages", handle(async (req, res) => res.json(await fetchMessages(parseId(req.params.id)))));

export default router;
