// display helpers. times are shown in utc, matching what the backend stores

const pad = (n: number) => String(n).padStart(2, "0");
const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

const toDate = (value: string | null | undefined) => {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
};

export const fmtDateTime = (value: string | null | undefined) => {
  const d = toDate(value);
  if (!d) return "-";
  return `${MONTHS[d.getUTCMonth()]} ${pad(d.getUTCDate())}, ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
};

export const fmtDay = (value: string | null | undefined) => {
  const d = toDate(value);
  return d ? `${MONTHS[d.getUTCMonth()]} ${pad(d.getUTCDate())}` : "-";
};

export const fmtRelative = (value: string | null | undefined) => {
  const d = toDate(value);
  if (!d) return "never";
  const seconds = Math.round((Date.now() - d.getTime()) / 1000);
  if (seconds < 60) return "just now";
  const units: [number, string][] = [
    [60, "min"],
    [3600, "h"],
    [86400, "d"],
    [2592000, "mo"]
  ];
  let label = `${Math.floor(seconds / 60)} min`;
  for (const [size, unit] of units) if (seconds >= size) label = `${Math.floor(seconds / size)} ${unit}`;
  return `${label} ago`;
};

export const fmtNumber = (value: number | null | undefined) =>
  value === null || value === undefined ? "-" : new Intl.NumberFormat("en-US").format(value);

export const fmtScore = (value: number | null | undefined, digits = 2) =>
  value === null || value === undefined || Number.isNaN(value) ? "-" : value.toFixed(digits);

export const humanize = (value: string | null | undefined) =>
  value ? value.replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim().toLowerCase() : "-";

// 45 s, 12 min, 3.5 h. for how long something went on
export const fmtSpan = (from: string | null | undefined, to: string | null | undefined) => {
  const start = toDate(from);
  const end = toDate(to);
  if (!start || !end) return "-";
  const seconds = Math.max(0, Math.round((end.getTime() - start.getTime()) / 1000));
  if (seconds < 120) return `${seconds} s`;
  if (seconds < 7200) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172800) return `${(seconds / 3600).toFixed(1)} h`;
  return `${Math.round(seconds / 86400)} d`;
};

// rust serializes enum names without separators, spell the known ones out
const EVENT_NAMES: Record<string, string> = {
  processexecution: "process execution",
  networkconnection: "network connection",
  privilegeescalation: "privilege escalation",
  fileaccess: "file access",
  systemevent: "system event",
  webrequest: "web request"
};
export const eventName = (value: string | null | undefined) =>
  value ? (EVENT_NAMES[value.toLowerCase()] ?? humanize(value)) : "-";

// a spreadsheet runs whatever starts with one of = + - @, and half of what is in a log was written by strangers.
// where columns are separated by semicolons, a new cell can also start in the middle of a text
export const csvEscape = (value: unknown) => {
  const text = value === null || value === undefined ? "" : String(value);
  const safe = text.replace(/(^|[;\t\r\n])(\s*)(?=[=+\-@])/g, "$1$2'");
  return /[",;\t\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
};

export const downloadFile = (name: string, content: string, type: string) => {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
};

// "firefox on windows", from what a browser says about itself. enough to recognize one's own
export const browserName = (agent: string | null) => {
  if (!agent) return "unknown program";
  const find = (names: [RegExp, string][]) => names.find(([known]) => known.test(agent))?.[1];
  // the order matters, most of them also claim to be chrome or safari
  const browser = find([[/Edg/, "edge"], [/OPR/, "opera"], [/Firefox|FxiOS/, "firefox"], [/Chrome|CriOS/, "chrome"], [/Safari/, "safari"]]);
  const system = find([[/Windows/, "windows"], [/Android/, "android"], [/iPhone|iPad/, "ios"], [/Mac OS X/, "macos"], [/CrOS/, "chromeos"], [/Linux/, "linux"]]);
  return browser ? `${browser}${system ? ` on ${system}` : ""}` : agent.slice(0, 60);
};

// att&ck 20 split defense evasion. what aegoria filed under it was nearly always the impairing kind
export const stage = (tactic: string) => (tactic === "defense evasion" ? "defense impairment" : tactic);

// "2019 to 2021", for how long a real attack went on
export const years = (from: string | null, to: string | null) => {
  const a = from?.slice(0, 4);
  const b = to?.slice(0, 4);
  return !a ? "-" : !b || a === b ? a : `${a} to ${b}`;
};

// what an investigation decided, in words
export const VERDICT_NAMES: Record<"attack" | "false_alarm" | "expected" | "unclear", string> = {
  attack: "real attack",
  false_alarm: "false alarm",
  expected: "expected activity",
  unclear: "not clear yet"
};

// what the role of an account allows
export const ROLE_HELP = {
  reader: "sees everything, changes nothing",
  analyst: "works on incidents and alerts",
  admin: "does everything an analyst does, and takes care of accounts, webhooks and imports"
};

// whether an address only leads somewhere on this computer
export const isLocal = (address: string) => /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/.test(address);

// "1 report", "3 reports". many is for words that do not just take an s
export function count(n: number, one: string, many = `${one}s`): string {
  return `${fmtNumber(n)} ${n === 1 ? one : many}`;
}
