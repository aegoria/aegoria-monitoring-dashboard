// adds to the record of who did what. client is the connection of the change it belongs to, so there is never one
// without the other. it comes last in a transaction: entries are written one at a time, the next one waits for the
// commit
export const record = (client, by, area, what) =>
  client.query("INSERT INTO record_entries (who, address, area, what) VALUES ($1, $2, $3, $4)", [
    by.username ?? null,
    by.address?.slice(0, 64) ?? null,
    area,
    what
  ]);
