// codes from an authenticator app, rfc 6238 as they all do it: sha1, six digits, a new one every 30 seconds
import crypto from "node:crypto";

import { safeEqual } from "./secrets.js";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export const base32 = (bytes) => {
  const bits = [...bytes].map((b) => b.toString(2).padStart(8, "0")).join("");
  return (bits.match(/.{1,5}/g) ?? []).map((five) => ALPHABET[Number.parseInt(five.padEnd(5, "0"), 2)]).join("");
};

export const codeAt = (secret, step) => {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = crypto.createHmac("sha1", secret).update(counter).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
};

// which half minute a code belongs to, or undefined. clocks differ, so the ones before and after are fine too
export const stepOf = (secret, code, now = Date.now()) => {
  const step = Math.floor(now / 30_000);
  return [step, step - 1, step + 1].find((s) => safeEqual(codeAt(secret, s), code));
};

// for the day the phone is gone. 80 random bits each, written so that they can be copied by hand
export const newRecoveryCodes = () =>
  Array.from({ length: 8 }, () => base32(crypto.randomBytes(10)).toLowerCase().match(/.{4}/g).join("-"));

export const plainRecoveryCode = (text) => text.toLowerCase().replace(/[^a-z2-7]/g, "");
