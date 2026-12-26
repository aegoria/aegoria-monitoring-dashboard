// requests to an address that somebody typed into the console. the api usually stands where the inside of a network
// can be reached, so whoever may enter an address could look around in there without the checks below
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";

import config from "../config.js";

const TIMEOUT_MS = 10_000;

// what iana sets apart: private and local networks, this machine, multicast, documentation, and ways to wrap one
// of those into another address
const RESERVED = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
  "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
  "203.0.113.0/24", "224.0.0.0/3", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"];

const familyOf = (ip) => (net.isIPv6(ip) ? "ipv6" : "ipv4");

const listOf = (ranges, name) => {
  const list = new net.BlockList();
  for (const range of ranges) {
    const [ip, bits] = range.split("/");
    const longest = net.isIPv6(ip) ? 128 : 32;
    if (!net.isIP(ip) || !/^\d{1,3}$/.test(bits ?? longest) || Number(bits ?? longest) > longest) {
      throw new Error(`${name}: "${range}" is not an address or a range such as 10.1.0.0/16`);
    }
    list.addSubnet(ip, Number(bits ?? longest), familyOf(ip));
  }
  return list;
};

const reserved = listOf(RESERVED);
const globalV6 = listOf(["2000::/3"]);
// addresses inside the network that whoever runs the server opened, for a chat server of one's own
const opened = listOf(config.webhookAllow, "AEGORIA_WEBHOOK_ALLOW");

const isOpened = (ip) => opened.check(ip, familyOf(ip));
const isPublic = (ip) => !reserved.check(ip, familyOf(ip)) && (net.isIPv4(ip) || globalV6.check(ip, "ipv6"));

// the message is written for whoever entered the address
export class NotReachable extends Error {}

// without encryption the message, and the secret part of many addresses, could be read on the way
const mayReach = (ip, url) => isOpened(ip) || (url.protocol === "https:" && isPublic(ip));
const refusal = (url, host) =>
  new NotReachable(
    url.protocol === "https:"
      ? `${host} is inside a network. AEGORIA_WEBHOOK_ALLOW on the server can open it`
      : "only https is allowed, except to addresses that AEGORIA_WEBHOOK_ALLOW opens on the server"
  );

// the connection is made to exactly the addresses that were checked. asking a second time could get another answer
const lookupFor = (url) => (host, options, done) =>
  dns.lookup(host, { ...options, all: true }, (err, found) => {
    if (err) return done(err);
    const allowed = found.filter(({ address }) => mayReach(address, url));
    if (allowed.length === 0) return done(refusal(url, host));
    return options.all ? done(null, allowed) : done(null, allowed[0].address, allowed[0].family);
  });

const hostOf = (url) => url.hostname.replace(/^\[|\]$/g, "");

// throws unless something may be sent there
export const checkAddress = async (url) => {
  const host = hostOf(url);
  if (net.isIP(host)) {
    if (!mayReach(host, url)) throw refusal(url, host);
    return;
  }
  await new Promise((resolve, reject) => {
    lookupFor(url)(host, { all: true }, (err) => (err ? reject(err) : resolve()));
  });
};

const REASONS = {
  ENOTFOUND: "there is no such name",
  EAI_AGAIN: "the name could not be looked up",
  ECONNREFUSED: "nothing listens there",
  ECONNRESET: "the connection was cut",
  EHOSTUNREACH: "there is no way to that address",
  ENETUNREACH: "there is no way to that address",
  ABORT_ERR: `no answer within ${TIMEOUT_MS / 1000} seconds`
};
export const reasonOf = (err) => (err instanceof NotReachable ? err.message : (REASONS[err.code] ?? `${err.code ?? err.message}`));

// the status of the answer. what else it says is nobody's business here, and a redirect is not followed, it could
// lead anywhere
export const post = async (url, headers, body) => {
  const host = hostOf(url);
  // a lookup only happens for names
  if (net.isIP(host) && !mayReach(host, url)) throw refusal(url, host);
  return new Promise((resolve, reject) => {
    const request = (url.protocol === "https:" ? https : http).request(
      url,
      {
        method: "POST",
        agent: false,
        lookup: lookupFor(url),
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), "User-Agent": "aegoria", ...headers }
      },
      (response) => {
        response.destroy();
        resolve(response.statusCode);
      }
    );
    request.on("error", reject);
    request.end(body);
  });
};
