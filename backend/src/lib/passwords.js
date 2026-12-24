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
