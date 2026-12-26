// the first start, before there is a database. in a file of its own because the settings are read once per process
import assert from "node:assert/strict";
import { once } from "node:events";
import net from "node:net";
import { test } from "node:test";
import pg from "pg";

import config from "../src/config.js";

const { host, port } = config.db;

// postgres behind something that breaks the connection right before the client would read that the database is missing
const breaking = async (hangUp) => {
  const between = net.createServer((client) => {
    const server = net.connect(port, host);
    client.pipe(server);
    server.on("data", (data) => (data.includes("3D000") ? hangUp(client) : client.write(data)));
    server.on("close", () => client.destroy());
    client.on("close", () => server.destroy());
    for (const socket of [client, server]) socket.on("error", () => {});
  });
  await once(between.listen(0, "127.0.0.1"), "listening");
  Object.assign(config.db, { host: "127.0.0.1", port: between.address().port, database: "aegoria_test_first_start" });
  return between;
};

const HANGING_UP = { "is reset": (socket) => socket.resetAndDestroy(), "just ends": (socket) => socket.end() };

for (const [how, hangUp] of Object.entries(HANGING_UP)) {
  test(`a missing database is created, also when the connection ${how} before postgres can say that it is missing`, async () => {
    const between = await breaking(hangUp);
    const admin = new pg.Client({ ...config.db, database: "postgres" });
    await admin.connect();
    await admin.query("DROP DATABASE IF EXISTS aegoria_test_first_start");
    await admin.end();

    const { default: db } = await import(`../src/db/db.js?${encodeURIComponent(how)}`); // one that has not started yet
    try {
      assert.equal(await db.ping(), true);
      assert.equal((await db.query("SELECT COUNT(*)::int AS n FROM incidents")).rows[0].n, 0);
    } finally {
      await db.end();
      between.close();
    }
  });
}
