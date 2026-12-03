import express from "express";

import { fetchDeviceById, fetchDevices } from "../services/deviceService.js";
import { handle, notFound, parseText } from "../lib/http.js";

const router = express.Router();

router.get(
  "/",
  handle(async (req, res) => {
    res.json(await fetchDevices());
  })
);

router.get(
  "/:id",
  handle(async (req, res) => {
    const device = await fetchDeviceById(parseText(req.params.id, "id", 50));
    if (!device) throw notFound("device");
    res.json(device);
  })
);

export default router;
