// small request helpers shared by every route
import express from "express";

export class HttpError extends Error {
  // details are sent along with the message
  constructor(status, message, details = {}) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

export const badRequest = (message) => new HttpError(400, message);
export const notFound = (what) => new HttpError(404, `${what} not found`);
export const conflict = (message) => new HttpError(409, message);
export const tooMany = (what, seconds, help = "") => {
  const minutes = Math.ceil(seconds / 60);
  const [n, unit] = minutes < 90 ? [minutes, "minute"] : [Math.ceil(minutes / 60), "hour"];
  return new HttpError(429, `too many ${what}, try again in ${n} ${unit}${n === 1 ? "" : "s"}${help}`, { retry_after: seconds });
};

// postgres stores neither zero bytes nor broken unicode, and log lines can contain both. one such
// line must not be able to keep a whole report out of the database
const storable = (key, value) =>
  typeof value === "string" ? value.replaceAll("\0", "").toWellFormed() : value;
export const readJson = (limit) => express.json({ limit, reviver: storable });

// wraps async handlers so rejections reach the error middleware
export const handle = (fn) => (req, res, next) => {
  Promise.resolve(fn(req, res, next)).catch(next);
};

export const parseId = (value, name = "id") => {
  if (!/^\d{1,9}$/.test(String(value ?? ""))) {
    throw badRequest(`${name} must be a positive integer`);
  }
  return Number(value);
};

export const parsePage = (query, { defaultLimit = 50, maxLimit = 500 } = {}) => {
  const limit = query.limit === undefined ? defaultLimit : Number(query.limit);
  const offset = query.offset === undefined ? 0 : Number(query.offset);
  if (!Number.isInteger(limit) || limit < 1 || limit > maxLimit) {
    throw badRequest(`limit must be between 1 and ${maxLimit}`);
  }
  if (!Number.isInteger(offset) || offset < 0) {
    throw badRequest("offset must be zero or more");
  }
  return { limit, offset };
};

export const parseDate = (value, name) => {
  if (value === undefined || value === "") return undefined;
  const date = new Date(String(value));
  if (Number.isNaN(date.getTime())) throw badRequest(`${name} must be an iso date`);
  return date.toISOString();
};

export const parseText = (value, name, max = 120) => {
  if (value === undefined || value === "") return undefined;
  const text = String(value).trim();
  if (text.length > max) throw badRequest(`${name} is too long`);
  return text;
};

export const parseChoice = (value, name, choices) => {
  if (value === undefined || value === "") return undefined;
  const text = String(value).toLowerCase();
  if (!choices.includes(text)) {
    throw badRequest(`${name} must be one of: ${choices.join(", ")}`);
  }
  return text;
};

// builds "where a = $1 and b = $2" from optional filters
export class Where {
  constructor() {
    this.parts = [];
    this.values = [];
  }

  add(sql, value) {
    if (value === undefined) return this;
    this.values.push(value);
    this.parts.push(sql.replaceAll("?", `$${this.values.length}`));
    return this;
  }

  get sql() {
    return this.parts.length ? `WHERE ${this.parts.join(" AND ")}` : "";
  }

  next() {
    return `$${this.values.length + 1}`;
  }
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const ALERT_STATUSES = ["open", "acknowledged", "resolved"];
export const INCIDENT_STATUSES = ["open", "investigating", "resolved", "dismissed"];
