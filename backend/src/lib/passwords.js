import crypto from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(crypto.scrypt);

// 32 mb of memory and about a tenth of a second per try, one of the settings owasp recommends. they are
// stored with every hash, so they can be raised later and old passwords still work
export const COST = { N: 2 ** 15, r: 8, p: 3 };

const derive = (password, salt, { N, r, p }) =>
  scrypt(password.normalize("NFKC"), salt, 32, { N, r, p, maxmem: 256 * N * r });

export const hashPassword = async (password) => {
  const salt = crypto.randomBytes(16);
  const key = await derive(password, salt, COST);
  return ["scrypt", COST.N, COST.r, COST.p, salt.toString("base64url"), key.toString("base64url")].join("$");
};

export const verifyPassword = async (password, stored) => {
  const [, N, r, p, salt, key] = stored.split("$");
  const actual = await derive(password, Buffer.from(salt, "base64url"), { N: Number(N), r: Number(r), p: Number(p) });
  return crypto.timingSafeEqual(actual, Buffer.from(key, "base64url"));
};

const GUESSED_FIRST = ["password", "passwort", "motdepasse", "aegoria", "qwerty", "azerty", "123456"];

// why a new password will not do, or null. length is what counts, so nothing about capitals and symbols
export const passwordProblem = (password, username) => {
  if (typeof password !== "string" || password.length < 12) return "use at least 12 characters";
  if (password.length > 200) return "use at most 200 characters";
  if (new Set(password).size < 6) return "use more different characters";
  const plain = password.toLowerCase();
  if (username.length > 3 && plain.includes(username.toLowerCase())) return "leave the username out of it";
  const word = GUESSED_FIRST.find((w) => plain.includes(w));
  return word ? `"${word}" is one of the first things to be guessed, leave it out` : null;
};
