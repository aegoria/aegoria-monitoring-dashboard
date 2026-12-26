// tells other programs about new incidents. quiet on purpose: nothing below the chosen severity, nothing that
// strangers tried in vain, nothing from imported logs, and one message for everything that came up in the meantime
import crypto from "node:crypto";

import config from "../config.js";
import db from "../db/db.js";
import { record } from "../db/record.js";
import { badRequest, conflict, notFound, SEVERITIES } from "../lib/http.js";
import { publish } from "../lib/live.js";
import { checkAddress, post, reasonOf } from "../lib/outside.js";
import { decrypt, encrypt } from "../lib/secrets.js";

export const FORMATS = ["json", "chat"];
export const LEVELS = ["critical", "high", "medium"];

const PURPOSE = "webhooks";
const MAX_WEBHOOKS = 10;
const MAX_INCIDENTS = 10;
// old logs that are read for the first time are no news
const NEWS_DAYS = 7;
const RETRY_AFTER = [10, 60, 300, 1800];
const LOOK_EVERY_MS = 5_000;

const isWorse = (a, b) => SEVERITIES.indexOf(a) < SEVERITIES.indexOf(b);
const isOld = (time) => !time || Date.now() - new Date(time).getTime() > NEWS_DAYS * 86_400_000;

// what a report says that was not known before. known is the incident as it was stored, if it was
export const newsOf = (incident, known, reopenedBy) => {
  if (incident.background || incident.source || isOld(incident.last_seen) || known?.status === "dismissed") return null;
  if (reopenedBy) return { change: "reopened", topic: `${incident.key}/reopened/${reopenedBy}` };
  if (!known || isWorse(incident.severity, known.severity)) return { change: null, topic: `${incident.key}/${incident.severity}` };
  // it came out of an old log, or was quiet for so long that nobody thinks of it any more
  if (isOld(known.last_seen) && known.status !== "resolved") {
    return { change: "back", topic: `${incident.key}/back/${new Date(known.last_seen).toISOString()}` };
  }
  return null;
};

// part of storing the report, so an incident is never there without its news or the other way round
export const queueNews = (client, news) =>
  client.query(
    `INSERT INTO webhook_news (webhook_id, incident_id, change, topic)
     SELECT w.id, n.id, COALESCE(n.change, CASE WHEN EXISTS
              (SELECT 1 FROM webhook_news t WHERE t.webhook_id = w.id AND t.incident_id = n.id) THEN 'worse' ELSE 'new' END),
            n.topic
     FROM unnest($1::int[], $2::text[], $3::text[], $4::text[]) AS n(id, change, topic, severity)
     JOIN webhooks w ON NOT w.paused
       AND array_position($5::text[], n.severity) <= array_position($5::text[], w.min_severity::text)
     ON CONFLICT (webhook_id, topic) DO NOTHING`,
    [...["id", "change", "topic", "severity"].map((name) => news.map((n) => n[name])), SEVERITIES]
  );

const linkTo = (id) => `${config.consoleUrl}/incidents/${id}`;

// host and user names come out of logs, so a stranger may have chosen them. in a chat, some of what they could
// contain would call everybody, or look like a link of ours
const plain = (text) =>
  String(text)
    .replace(/\s+/g, " ")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/@|:(?=\/\/)|\](?=\()/g, "$&\u200b");

const CHANGES = { new: "", worse: "it got worse: ", reopened: "it goes on: ", back: "it goes on: " };

const bodyOf = (format, incidents, more) => {
  if (format === "chat") {
    const lines = incidents.map((i) => `${CHANGES[i.change]}${plain(i.title)} (${i.severity})\n${linkTo(i.id)}`);
    if (more) lines.push(`and ${more} more: ${config.consoleUrl}/incidents`);
    return JSON.stringify({ text: lines.join("\n") });
  }
  const data = { incidents: incidents.map((i) => ({ ...i, url: linkTo(i.id) })), more };
  return JSON.stringify({ type: "incidents", timestamp: new Date().toISOString(), data });
};

const testBody = (format) =>
  JSON.stringify(
    format === "chat"
      ? { text: `aegoria can write here. new incidents will be announced with a link to ${config.consoleUrl}` }
      : { type: "test", timestamp: new Date().toISOString(), data: {} }
  );

// without incidents it is a test. that is sent once, while somebody waits for the result, and never has a next try:
// one that was cut off by a restart would keep back all the news after it
const addMessage = async (client, webhook, body, incidents) => {
  const id = crypto.randomUUID();
  await client.query(
    `INSERT INTO webhook_messages (id, webhook_id, body, incidents, next_try)
     VALUES ($1, $2, $3, $4, CASE WHEN $4::int > 0 THEN NOW() END)`,
    [id, webhook, body, incidents]
  );
  return id;
};

// writes the next message of one webhook that has something to say, and says whether there was one. the first news
// waits ten seconds for what follows, then there is a message every ten minutes at most, or every minute while
// something is critical. as long as one has not arrived, no other is written
const writeMessage = () =>
  db.transaction(async (client) => {
    const { rows } = await client.query(
      `SELECT w.id, w.format FROM webhooks w
       WHERE NOT w.paused
         AND NOT EXISTS (SELECT 1 FROM webhook_messages m WHERE m.webhook_id = w.id AND m.next_try IS NOT NULL)
         AND EXISTS (
           SELECT 1 FROM webhook_news n JOIN incidents i ON i.id = n.incident_id
           WHERE n.webhook_id = w.id AND NOT n.told AND n.created_at < NOW() - interval '10 seconds'
             AND NOT EXISTS (
               SELECT 1 FROM webhook_messages m
               WHERE m.webhook_id = w.id AND m.incidents > 0
                 AND m.created_at > NOW() - CASE i.severity WHEN 'critical' THEN interval '1 minute' ELSE interval '10 minutes' END))
       LIMIT 1 FOR UPDATE OF w SKIP LOCKED`
    );
    const webhook = rows[0];
    if (!webhook) return false;
    const { rows: incidents } = await client.query(
      `WITH news AS (
         UPDATE webhook_news SET told = TRUE WHERE webhook_id = $1 AND NOT told RETURNING id, incident_id, change
       ), changed AS (
         SELECT DISTINCT ON (incident_id) incident_id, change FROM news ORDER BY incident_id, id
       )
       SELECT c.change, i.id, i.incident_key AS key, i.title, i.summary, i.severity, i.score, i.status, i.hosts, i.techniques,
              i.payload -> 'users' AS users, i.payload -> 'source_ips' AS source_ips, i.first_seen, i.last_seen,
              i.event_count AS events, i.payload -> 'recommendations' -> 0 AS advice
       FROM changed c JOIN incidents i ON i.id = c.incident_id
       ORDER BY i.score DESC, i.id`,
      [webhook.id]
    );
    if (!incidents.length) return false; // another api on the same database was faster
    const shown = incidents.slice(0, MAX_INCIDENTS);
    await addMessage(client, webhook.id, bodyOf(webhook.format, shown, incidents.length - shown.length), incidents.length);
    return true;
  });

// whoever takes a message moves its next try into the future first. so nobody else takes it, and if this process
// dies halfway it is sent again
const takeMessages = async (only = null) => {
  const { rows } = await db.query(
    `UPDATE webhook_messages m
     SET attempts = attempts + 1,
         next_try = CASE WHEN incidents > 0 THEN NOW() + make_interval(secs => COALESCE(($1::int[])[attempts + 1], 3600)) END
     FROM webhooks w
     WHERE w.id = m.webhook_id AND m.id IN (
       SELECT t.id FROM webhook_messages t JOIN webhooks p ON p.id = t.webhook_id
       WHERE t.id = $2 OR ($2::uuid IS NULL AND t.next_try <= NOW() AND NOT p.paused)
       ORDER BY t.next_try LIMIT 10 FOR UPDATE OF t SKIP LOCKED)
     RETURNING m.id, m.body, w.address, w.signing_key`,
    [RETRY_AFTER, only]
  );
  return rows;
};

const open = (text) => {
  try {
    return decrypt(text, PURPOSE);
  } catch {
    throw new Error("it was saved with another AUTH_SECRET. remove it and add it again");
  }
};

// signed the way standardwebhooks.com describes, there are libraries to check it with. the time is part of it, so
// a message somebody caught cannot be used again later
const signed = (key, id, body) => {
  const at = Math.floor(Date.now() / 1000);
  const signature = crypto.createHmac("sha256", key).update(`${id}.${at}.${body}`).digest("base64");
  return { "webhook-id": id, "webhook-timestamp": String(at), "webhook-signature": `v1,${signature}` };
};

const problemWith = (status) => {
  if (status >= 200 && status < 300) return null;
  if (status >= 300 && status < 400) return `it answered with a redirect (${status}). enter the address it leads to`;
  return `it answered with ${status}`;
};

const send = async ({ id, body, address, signing_key: key }) => {
  let problem;
  try {
    problem = problemWith(await post(new URL(open(address).toString()), signed(open(key), id, body), body));
  } catch (err) {
    problem = reasonOf(err);
  }
  await db.query(
    `UPDATE webhook_messages
     SET problem = $2, sent_at = CASE WHEN $2::text IS NULL THEN NOW() END,
         next_try = CASE WHEN $2::text IS NOT NULL AND created_at > NOW() - interval '2 days' THEN next_try END
     WHERE id = $1`,
    [id, problem]
  );
  publish("webhooks");
  return problem;
};

export const sendDue = async () => {
  while (await writeMessage());
  await Promise.all((await takeMessages()).map(send));
};

export const startSending = () => {
  let tidied = 0;
  const look = async () => {
    let wait = LOOK_EVERY_MS;
    try {
      await sendDue();
      if (Date.now() - tidied > 3_600_000) {
        await db.query("DELETE FROM webhook_messages WHERE created_at < NOW() - interval '30 days'");
        tidied = Date.now();
      }
    } catch (err) {
      // most likely the database is away, and that is in the log already
      wait = 60_000;
      console.error("[webhooks]", err.message);
    }
    setTimeout(look, wait).unref();
  };
  void look();
};

const parseAddress = (text) => {
  let url;
  try {
    url = new URL(text);
  } catch {
    throw badRequest("the address must look like https://example.com/hooks/1");
  }
  if (!["https:", "http:"].includes(url.protocol)) throw badRequest("the address must start with https://");
  // it would be shown to every other admin
  if (url.username || url.password) throw badRequest("leave the name and the password out of the address");
  url.hash = "";
  return url;
};

export const fetchWebhooks = async () => {
  const { rows } = await db.query(
    `SELECT w.id, w.name, w.host, w.format, w.min_severity, w.paused, w.created_at,
            (SELECT MAX(sent_at) FROM webhook_messages m WHERE m.webhook_id = w.id) AS last_sent,
            l.problem, l.attempts, l.next_try
     FROM webhooks w
     LEFT JOIN LATERAL (SELECT * FROM webhook_messages m WHERE m.webhook_id = w.id ORDER BY m.created_at DESC LIMIT 1) l ON TRUE
     ORDER BY w.id`
  );
  return rows;
};

const fetchWebhook = async (id) => {
  const found = (await fetchWebhooks()).find((w) => w.id === id);
  if (!found) throw notFound("webhook");
  return found;
};

export const addWebhook = async (by, { name, address, format, min_severity: level }) => {
  if (config.auth.secretIsTemporary) {
    throw conflict("set AUTH_SECRET on the server first. without it the address could not be read after a restart");
  }
  const url = parseAddress(address);
  try {
    await checkAddress(url);
  } catch (err) {
    throw badRequest(reasonOf(err));
  }
  const key = crypto.randomBytes(32);
  const id = await db.transaction(async (client) => {
    await client.query("LOCK TABLE webhooks IN SHARE ROW EXCLUSIVE MODE");
    const { rows: have } = await client.query("SELECT COUNT(*)::int AS n FROM webhooks");
    if (have[0].n >= MAX_WEBHOOKS) throw conflict(`there are ${MAX_WEBHOOKS} already, remove one first`);
    const { rows } = await client.query(
      `INSERT INTO webhooks (name, host, address, signing_key, format, min_severity) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
      [name, url.host, encrypt(Buffer.from(url.href), PURPOSE), encrypt(key, PURPOSE), format, level]
    );
    await record(client, by, "webhooks", `added ${name}, which tells ${url.host} about incidents from ${level} on`);
    return rows[0].id;
  });
  publish("webhooks");
  return { ...(await fetchWebhook(id)), signing_key: `whsec_${key.toString("base64")}` };
};

export const changeWebhook = async (by, id, { paused, min_severity: level }) => {
  await db.transaction(async (client) => {
    const { rows } = await client.query("SELECT * FROM webhooks WHERE id = $1 FOR UPDATE", [id]);
    const before = rows[0];
    if (!before) throw notFound("webhook");
    if (level !== undefined && level !== before.min_severity) {
      await client.query("UPDATE webhooks SET min_severity = $2 WHERE id = $1", [id, level]);
      await record(client, by, "webhooks", `${before.name} now tells about incidents from ${level} on, before from ${before.min_severity}`);
    }
    if (paused !== undefined && paused !== before.paused) {
      await client.query("UPDATE webhooks SET paused = $2 WHERE id = $1", [id, paused]);
      if (paused) {
        // nobody wants to hear all of it afterwards
        await client.query("UPDATE webhook_news SET told = TRUE WHERE webhook_id = $1", [id]);
        await client.query("UPDATE webhook_messages SET next_try = NULL WHERE webhook_id = $1", [id]);
      }
      await record(client, by, "webhooks", `${paused ? "paused" : "started"} ${before.name}`);
    }
  });
  publish("webhooks");
  return fetchWebhook(id);
};

export const removeWebhook = async (by, id) => {
  await db.transaction(async (client) => {
    const { rows } = await client.query("DELETE FROM webhooks WHERE id = $1 RETURNING name, host", [id]);
    if (!rows[0]) throw notFound("webhook");
    await record(client, by, "webhooks", `removed ${rows[0].name}, which told ${rows[0].host}`);
  });
  publish("webhooks");
};

export const testWebhook = async (by, id) => {
  const message = await db.transaction(async (client) => {
    const { rows } = await client.query("SELECT name, format FROM webhooks WHERE id = $1", [id]);
    if (!rows[0]) throw notFound("webhook");
    await record(client, by, "webhooks", `sent a test to ${rows[0].name}`);
    return addMessage(client, id, testBody(rows[0].format), 0);
  });
  const [taken] = await takeMessages(message);
  if (!taken) throw notFound("webhook"); // somebody removed it just now
  const problem = await send(taken);
  return { arrived: problem === null, problem, links_to: config.consoleUrl };
};

export const fetchMessages = async (id) => {
  await fetchWebhook(id);
  const { rows } = await db.query(
    `SELECT id, created_at, incidents, attempts, next_try, sent_at, problem FROM webhook_messages
     WHERE webhook_id = $1 ORDER BY created_at DESC LIMIT 20`,
    [id]
  );
  return rows;
};
