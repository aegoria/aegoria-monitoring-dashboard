import db from "../db/db.js";
import { record } from "../db/record.js";
import { Where } from "../lib/http.js";

export const AREAS = ["sign in", "accounts", "incidents", "alerts", "imports", "webhooks"];

// strangers can fail to sign in as often as they like. past this many in an hour only their number is kept
const LISTED_PER_HOUR = 200;
const HOUR_MS = 60 * 60 * 1000;
let failures = 0;

const endOfHour = async () => {
  const unlisted = failures - LISTED_PER_HOUR;
  failures = 0;
  if (unlisted <= 0) return;
  try {
    await record(db, {}, "sign in", `${unlisted} more failed attempts within an hour, too many to list one by one`);
  } catch (err) {
    console.error("[record]", err.message);
  }
};

export const recordFailure = async (by, what) => {
  if (failures === 0) setTimeout(endOfHour, HOUR_MS).unref();
  failures += 1;
  if (failures <= LISTED_PER_HOUR) await record(db, by, "sign in", what);
};

export const fetchRecord = async (filters, { limit, offset }) => {
  const where = new Where()
    .add("area = ?", filters.area)
    .add("position(lower(?) in lower(concat_ws(' ', who, address, what))) > 0", filters.q);
  const [total, rows] = await Promise.all([
    db.query(`SELECT COUNT(*)::int AS n FROM record_entries ${where.sql}`, where.values),
    db.query(
      `SELECT id::int AS id, at, who, address, area, what FROM record_entries ${where.sql}
       ORDER BY record_entries.id DESC LIMIT ${where.next()} OFFSET $${where.values.length + 2}`,
      [...where.values, limit, offset]
    )
  ]);
  return { items: rows.rows, total: total.rows[0].n, limit, offset };
};

// makes every seal again. broken_at is the first entry that does not follow from the one before it. cutting off the
// end breaks nothing, so a seal that was written down somewhere else can be looked for: noted_at is its entry
export const checkRecord = async (noted) => {
  const { rows } = await db.query(
    `SELECT COUNT(*)::int AS entries,
            MIN(id) FILTER (WHERE NOT fits)::int AS broken_at,
            MIN(id) FILTER (WHERE seal = $1)::int AS noted_at,
            (array_agg(seal ORDER BY id DESC))[1] AS seal
     FROM (
       SELECT id, seal,
              id = COALESCE(LAG(id) OVER w, 0) + 1
                AND seal = record_seal(LAG(seal) OVER w, id, at, who, address, area, what) AS fits
       FROM record_entries WINDOW w AS (ORDER BY id)
     ) e`,
    [noted ?? null]
  );
  return rows[0];
};
