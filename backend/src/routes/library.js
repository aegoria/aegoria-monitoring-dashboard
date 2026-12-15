// the case library, att&ck techniques, attacker addresses and imports
import express from "express";

import { badRequest, handle, notFound, parsePage, parseText } from "../lib/http.js";
import { publish } from "../lib/live.js";
import { fetchAddress, fetchAddresses } from "../services/addressService.js";
import { fetchCase, fetchTechnique, listCases } from "../services/caseService.js";
import { fetchImports, removeImport } from "../services/importService.js";

const router = express.Router();

const techniqueId = (value) => {
  const id = String(value ?? "").toUpperCase();
  if (!/^T\d{4}(\.\d{3})?$/.test(id)) throw badRequest("technique must look like T1110 or T1110.001");
  return id;
};
const address = (value) => {
  const ip = String(value ?? "");
  if (!/^[0-9a-fA-F:.]{2,64}$/.test(ip)) throw badRequest("address must be an ip address");
  return ip;
};
const source = (value) => {
  const name = String(value ?? "");
  if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(name)) throw badRequest("source is not a valid import name");
  return name;
};

router.get(
  "/cases",
  handle(async (req, res) => {
    const technique = req.query.technique ? techniqueId(req.query.technique) : undefined;
    res.json(await listCases({ q: parseText(req.query.q, "q", 120), technique }));
  })
);

router.get(
  "/cases/:id",
  handle(async (req, res) => {
    if (!/^C\d{4}$/.test(req.params.id)) throw badRequest("case id must look like C0024");
    const found = await fetchCase(req.params.id);
    if (!found) throw notFound("case");
    res.json(found);
  })
);

router.get(
  "/techniques/:id",
  handle(async (req, res) => {
    const found = await fetchTechnique(techniqueId(req.params.id));
    if (!found) throw notFound("technique");
    res.json(found);
  })
);

router.get(
  "/addresses",
  handle(async (req, res) => {
    const filters = { q: parseText(req.query.q, "q", 64), got_in: req.query.got_in === "true" };
    res.json(await fetchAddresses(filters, parsePage(req.query, { defaultLimit: 50, maxLimit: 200 })));
  })
);

router.get(
  "/addresses/:ip",
  handle(async (req, res) => {
    const found = await fetchAddress(address(req.params.ip));
    if (!found) throw notFound("address");
    res.json(found);
  })
);

router.get("/imports", handle(async (req, res) => res.json(await fetchImports())));

router.delete(
  "/imports/:source",
  handle(async (req, res) => {
    const result = await removeImport(source(req.params.source));
    if (result.reports === 0 && result.incidents === 0) throw notFound("import");
    publish("report", { removed: result.source });
    res.json(result);
  })
);

export default router;
