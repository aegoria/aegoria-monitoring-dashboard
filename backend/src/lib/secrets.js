import crypto from "node:crypto";

import config from "../config.js";

export const newToken = () => crypto.randomBytes(32).toString("base64url");

// for tokens and codes that are long and random. passwords are neither, see passwords.js
export const hashToken = (token) => crypto.createHash("sha256").update(token).digest("hex");

// compares digests of the same length, so neither content nor length leaks through timing
export const safeEqual = (a, b) => {
  const digest = (value) => crypto.createHash("sha256").update(String(value)).digest();
  return crypto.timingSafeEqual(digest(a), digest(b));
};

const keyFor = (purpose) => Buffer.from(crypto.hkdfSync("sha256", config.auth.secret, "", purpose, 32));

// a browser that signed in to an account gets one of these, and is recognized by it the next time. it opens
// nothing, it only keeps a stranger's wrong guesses from being counted against its owner
const signDevice = (account, id) =>
  crypto.createHmac("sha256", keyFor("known device")).update(`${account}/${id}`).digest("base64url");

export const newDevice = (account) => {
  const id = crypto.randomBytes(12).toString("base64url");
  return `${id}.${signDevice(account, id)}`;
};

// the id of a device that belongs to this account, otherwise null
export const deviceOf = (account, device) => {
  const [id, signature] = typeof device === "string" ? device.split(".", 2) : [];
  return id && signature && safeEqual(signature, signDevice(account, id)) ? id : null;
};
