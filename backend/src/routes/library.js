// the case library, att&ck techniques, attacker addresses and imports
import express from "express";

import { atLeast } from "../auth.js";
import { badRequest, handle, notFound, parsePage, parseText } from "../lib/http.js";
import { publish } from "../lib/live.js";
import { blocklist, fetchAddress, fetchAddresses } from "../services/addressService.js";
import { fetchCase, fetchGroup, fetchSoftware, fetchTechnique, listCases, listGroups, listReports } from "../services/caseService.js";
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

// addresses to block: those that kept failing and never got in, plus those in incidents judged real attacks
router.get(
  "/addresses/blocklist",
  handle(async (req, res) => {
    const failures = req.query.failures === undefined ? 10 : Number(req.query.failures);
    if (!Number.isInteger(failures) || failures < 1 || failures > 100000) throw badRequest("failures must be a whole number from 1");
    const rows = await blocklist(failures);
    const lines = [
      `# addresses to block, written by the aegoria dashboard on ${new Date().toISOString().slice(0, 10)}`,
      `# ${failures} or more failed logins and never got in, or part of an incident judged a real attack`,
      "# check it before use: a typo prone colleague behind a shared address would be blocked too",
      ...rows.map((r) => `${r.ip}  # ${r.reason}`)
    ];
    res.type("text/plain; charset=utf-8");
    res.attachment("blocklist.txt");
    res.send(`${lines.join("\n")}\n`);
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

router.get(
  "/groups",
  handle(async (req, res) => res.json(await listGroups({ q: parseText(req.query.q, "q", 120) })))
);

router.get(
  "/groups/:id",
  handle(async (req, res) => {
    if (!/^G\d{4}$/.test(req.params.id)) throw badRequest("group id must look like G0016");
    const found = await fetchGroup(req.params.id);
    if (!found) throw notFound("group");
    res.json(found);
  })
);

router.get(
  "/software/:id",
  handle(async (req, res) => {
    if (!/^S\d{4}$/.test(req.params.id)) throw badRequest("software id must look like S0154");
    const found = await fetchSoftware(req.params.id);
    if (!found) throw notFound("software");
    res.json(found);
  })
);

// the published reports behind the cases, groups and software
router.get(
  "/library",
  handle(async (req, res) => {
    const year = req.query.year === undefined || req.query.year === "" ? undefined : Number(req.query.year);
    if (year !== undefined && !(Number.isInteger(year) && year > 1900 && year < 3000)) throw badRequest("year must be a year");
    const subject = req.query.about ? String(req.query.about) : undefined;
    if (subject && !/^[CGS]\d{4}$/.test(subject)) throw badRequest("about must be a case, group or software id");
    res.json(listReports({ q: parseText(req.query.q, "q", 120), year, about: subject }, parsePage(req.query, { defaultLimit: 50, maxLimit: 200 })));
  })
);

router.get("/imports", handle(async (req, res) => res.json(await fetchImports())));

router.delete(
  "/imports/:source",
  atLeast("admin"),
  handle(async (req, res) => {
    const result = await removeImport(source(req.params.source), req.user);
    if (result.reports === 0 && result.incidents === 0) throw notFound("import");
    publish("report", { removed: result.source });
    res.json(result);
  })
);

export default router;
