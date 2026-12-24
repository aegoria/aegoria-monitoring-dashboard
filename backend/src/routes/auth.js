// signing in, and what everybody can do with their own account
import express from "express";

import { login, publicUser, requireAuth } from "../auth.js";
import { handle, parseId } from "../lib/http.js";
import { endOwnSessions, fetchSessions, signOut } from "../services/sessionService.js";

const router = express.Router();

router.post("/login", handle(login));

router.use(requireAuth);

router.get("/me", (req, res) => res.json({ user: publicUser(req.user), expires_at: req.user.expires_at }));

router.post(
  "/logout",
  handle(async (req, res) => {
    await signOut(req.user);
    res.json({ signed_out: true });
  })
);

router.get(
  "/sessions",
  handle(async (req, res) => {
    const sessions = await fetchSessions(req.user.id);
    res.json(sessions.map((s) => ({ ...s, current: s.id === req.user.session })));
  })
);
router.delete("/sessions", handle(async (req, res) => res.json({ ended: await endOwnSessions(req.user) })));
router.delete("/sessions/:id", handle(async (req, res) => res.json({ ended: await endOwnSessions(req.user, parseId(req.params.id)) })));

export default router;
