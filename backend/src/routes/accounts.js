// everybody's accounts, and the record of who did what. app.js lets only admins in here
import express from "express";

import { badRequest, handle, parseChoice, parseId, parsePage, parseText } from "../lib/http.js";
import { changeAccount, createAccount, endSessionsOf, fetchAccounts, newLink, ROLES } from "../services/accountService.js";
import { AREAS, checkRecord, fetchRecord } from "../services/recordService.js";
import { removeSecondFactorOf } from "../services/secondFactorService.js";
import { fetchSessions } from "../services/sessionService.js";

export const accounts = express.Router();

const parseUsername = (value) => {
  const username = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (!/^[a-z0-9][a-z0-9._-]{1,39}$/.test(username)) {
    throw badRequest("username must have 2 to 40 letters, digits, dots, dashes or underscores");
  }
  return username;
};

const parseName = (value) => {
  const name = typeof value === "string" ? value.replace(/\s+/g, " ").trim() : "";
  if (!name || name.length > 80 || /\p{C}/u.test(name)) throw badRequest("name must have 1 to 80 characters");
  return name;
};

const parseRole = (value) => {
  if (!ROLES.includes(value)) throw badRequest(`role must be one of: ${ROLES.join(", ")}`);
  return value;
};

accounts.get("/", handle(async (req, res) => res.json(await fetchAccounts())));

accounts.post(
  "/",
  handle(async (req, res) => {
    const { username, name, role } = req.body ?? {};
    const created = await createAccount(req.user, { username: parseUsername(username), name: parseName(name), role: parseRole(role) });
    res.status(201).json(created);
  })
);

accounts.patch(
  "/:id",
  handle(async (req, res) => {
    const { name, role, disabled } = req.body ?? {};
    if (disabled !== undefined && typeof disabled !== "boolean") throw badRequest("disabled must be true or false");
    const changes = {
      name: name === undefined ? undefined : parseName(name),
      role: role === undefined ? undefined : parseRole(role),
      disabled
    };
    res.json(await changeAccount(req.user, parseId(req.params.id), changes));
  })
);

accounts.post("/:id/link", handle(async (req, res) => res.json(await newLink(req.user, parseId(req.params.id)))));

accounts.delete(
  "/:id/second-factor",
  handle(async (req, res) => {
    await removeSecondFactorOf(req.user, parseId(req.params.id));
    res.json({ second_factor: false });
  })
);

accounts.get("/:id/sessions", handle(async (req, res) => res.json(await fetchSessions(parseId(req.params.id)))));
accounts.delete("/:id/sessions", handle(async (req, res) => res.json({ ended: await endSessionsOf(req.user, parseId(req.params.id)) })));
accounts.delete(
  "/:id/sessions/:session",
  handle(async (req, res) => {
    const session = parseId(req.params.session, "session");
    res.json({ ended: await endSessionsOf(req.user, parseId(req.params.id), session) });
  })
);

export const record = express.Router();

record.get(
  "/",
  handle(async (req, res) => {
    const filters = { area: parseChoice(req.query.area, "area", AREAS), q: parseText(req.query.q, "q", 120) };
    res.json(await fetchRecord(filters, parsePage(req.query)));
  })
);

record.get(
  "/check",
  handle(async (req, res) => {
    const noted = parseText(req.query.seal, "seal", 64)?.toLowerCase();
    if (noted && !/^[0-9a-f]{64}$/.test(noted)) throw badRequest("a seal has 64 characters, 0 to 9 and a to f");
    res.json(await checkRecord(noted));
  })
);
