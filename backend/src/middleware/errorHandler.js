import { DatabaseUnavailable } from "../db/db.js";

export const notFoundHandler = (req, res) => {
  res.status(404).json({ error: "route not found" });
};

// 4xx messages are safe to show, anything else is logged and replaced by a generic message
// eslint-disable-next-line no-unused-vars
export const errorHandler = (err, req, res, next) => {
  if (err instanceof DatabaseUnavailable) {
    return res.status(503).json({ error: "database unavailable, try again shortly" });
  }

  // body-parser errors (bad json, payload too large) carry their own status
  const status = Number.isInteger(err.status) ? err.status : 500;
  if (status >= 500) {
    console.error(`[error] ${req.method} ${req.originalUrl}`, err);
    return res.status(status).json({ error: "internal server error" });
  }
  const message = err.type === "entity.parse.failed" ? "request body is not valid json" : err.message;
  return res.status(status).json({ error: message });
};
