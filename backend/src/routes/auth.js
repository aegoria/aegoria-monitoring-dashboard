// signing in, and what everybody can do with their own account
import express from "express";

import { login, publicUser, requireAuth } from "../auth.js";
import { badRequest, handle, parseId, parseText } from "../lib/http.js";
import { passwordProblem } from "../lib/passwords.js";
import { changePassword, choosePassword, findLink } from "../services/accountService.js";
import { confirmSecondFactor, startSecondFactor, stopSecondFactor } from "../services/secondFactorService.js";
import { endOwnSessions, fetchSessions, signOut } from "../services/sessionService.js";
import { claimStopped, fetchStopped } from "../services/stoppedService.js";

const router = express.Router();

const checked = (password, username) => {
  const problem = passwordProblem(password, username);
  if (problem) throw badRequest(problem);
  return password;
};

router.post("/login", handle(login));

// the link an admin hands out. without a password it only says whose it is, so the page can greet them
router.post(
  "/link",
  handle(async (req, res) => {
    const { token, password } = req.body ?? {};
    if (typeof token !== "string") throw badRequest("token is required");
    const owner = await findLink(token);
    res.json(password === undefined ? owner : await choosePassword(token, checked(password, owner.username), req.ip));
  })
);

router.use(requireAuth);

router.get("/me", (req, res) => res.json({ user: publicUser(req.user), expires_at: req.user.expires_at }));

router.post(
  "/logout",
  handle(async (req, res) => {
    await signOut(req.user);
    res.json({ signed_out: true });
  })
);

router.post(
  "/password",
  handle(async (req, res) => {
    res.json(await changePassword(req.user, req.body?.current, checked(req.body?.password, req.user.username)));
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

router.post("/second-factor", handle(async (req, res) => res.json(await startSecondFactor(req.user, req.body?.password))));

router.post(
  "/second-factor/confirm",
  handle(async (req, res) => {
    if (typeof req.body?.code !== "string") throw badRequest("code is required");
    res.json(await confirmSecondFactor(req.user, req.body.code.replace(/\s/g, "")));
  })
);

router.post("/second-factor/remove", handle(async (req, res) => res.json(await stopSecondFactor(req.user, req.body?.password))));

// sign ins with the right password and no right code. taking one off the list says "that was me"
router.get("/stopped", handle(async (req, res) => res.json(await fetchStopped(req.user))));
router.delete(
  "/stopped/:address",
  handle(async (req, res) => {
    await claimStopped(req.user, parseText(req.params.address, "address", 64));
    res.json({ claimed: true });
  })
);

export default router;
