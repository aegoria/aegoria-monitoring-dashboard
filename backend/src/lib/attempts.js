// how often something was tried lately. in memory, so a restart starts from zero
const MAX_KEYS = 50_000;

class Attempts {
  #seen = new Map();

  constructor(max, minutes) {
    this.max = max;
    this.window = minutes * 60 * 1000;
  }

  // counts one more. 0 when it is allowed, otherwise the seconds until it is again. counted before the
  // password is checked, or a hundred guesses sent at once would all get through
  take(key) {
    const now = Date.now();
    let entry = this.#seen.get(key);
    if (!entry || entry.until <= now) entry = { count: 0, until: now + this.window };
    if (entry.count >= this.max) return Math.ceil((entry.until - now) / 1000);
    entry.count += 1;
    this.#seen.delete(key);
    this.#seen.set(key, entry); // the ones not heard of for longest are first
    if (this.#seen.size > MAX_KEYS) this.#seen.delete(this.#seen.keys().next().value);
    return 0;
  }

  // it was no failure after all
  giveBack(key) {
    const entry = this.#seen.get(key);
    if (entry) entry.count -= 1;
  }

  forget(key) {
    this.#seen.delete(key);
  }

  clear() {
    this.#seen.clear();
  }
}

// failures to sign in are counted for the place they come from, never for the account alone. otherwise anyone could
// lock a colleague out by failing on purpose
export const atAccount = new Attempts(5, 15); // at one account from one place
export const fromPlace = new Attempts(20, 15); // from one place at any account

// codes after the right password. three of a million fit at any time, so somebody who found out a password and keeps
// trying has a chance of about 4% in a whole year
export const codes = new Attempts(10, 6 * 60);

// what somebody who is signed in is asked for again
export const confirmations = new Attempts(5, 15);

// an ipv6 connection usually comes with a whole /64 to pick addresses from, so that counts as one place
export const network = (ip = "") => {
  const v4 = /(?:^|:)(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
  if (v4) return v4[1];
  const [head, tail] = ip.split("%")[0].split("::");
  const groups = (part) => (part ? part.split(":") : []);
  const start = groups(head), end = groups(tail);
  const all = [...start, ...Array(Math.max(0, 8 - start.length - end.length)).fill("0"), ...end];
  return `${all.slice(0, 4).map((g) => Number.parseInt(g, 16).toString(16)).join(":")}::/64`;
};
