// server sent events: tells every open console that something changed, and what kind of thing.
// the console then reloads what it is showing, so no security data travels through here

const clients = new Set();
const HEARTBEAT_MS = 25_000;

const send = (res, type, data) => res.write(`event: ${type}\ndata: ${JSON.stringify(data)}\n\n`);

export const publish = (type, data = {}) => {
  for (const { res } of clients) send(res, type, data);
};

export const streamUpdates = (req, res) => {
  res.set({ "Content-Type": "text/event-stream", Connection: "keep-alive", "X-Accel-Buffering": "no" });
  res.flushHeaders();
  send(res, "hello", {});

  const heartbeat = setInterval(() => res.write(": still here\n\n"), HEARTBEAT_MS);
  // a stream must not outlive the session it was opened with
  const expiry = setTimeout(() => res.end(), Math.min(req.user.expires_at - Date.now(), 2 ** 31 - 1));
  const client = { res, session: req.user.session };
  clients.add(client);
  res.on("close", () => {
    clearInterval(heartbeat);
    clearTimeout(expiry);
    clients.delete(client);
  });
};

export const endStreams = (sessions) => {
  for (const { res, session } of clients) if (sessions.includes(session)) res.end();
};

export const closeStreams = () => {
  for (const { res } of clients) res.end();
};
