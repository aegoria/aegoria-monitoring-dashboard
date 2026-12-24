import crypto from "node:crypto";

export const newToken = () => crypto.randomBytes(32).toString("base64url");

// for tokens and codes that are long and random. passwords are neither, see passwords.js
export const hashToken = (token) => crypto.createHash("sha256").update(token).digest("hex");

// compares digests of the same length, so neither content nor length leaks through timing
export const safeEqual = (a, b) => {
  const digest = (value) => crypto.createHash("sha256").update(String(value)).digest();
  return crypto.timingSafeEqual(digest(a), digest(b));
};
