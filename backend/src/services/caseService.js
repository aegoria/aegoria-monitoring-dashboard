// real attacks that were investigated and published, from mitre att&ck (data/attack.json, built by
// scripts/build-attack.mjs). read once, kept in memory: it never changes while the api runs
import { readFileSync } from "node:fs";

import db from "../db/db.js";

let data;
const attack = () => (data ??= JSON.parse(readFileSync(new URL("../../data/attack.json", import.meta.url), "utf8")));

// att&ck renumbers techniques now and then. incidents keep the id they were stored with
export const current = (id) => attack().moved[id] ?? id;
const family = (id) => id.split(".")[0];

export const about = () => {
  const { version, source, notice } = attack();
  return { version, source, notice, cases: attack().cases.length, techniques: Object.keys(attack().techniques).length };
};

export const briefTechnique = (id) => {
  const now = current(id);
  const t = attack().techniques[now];
  return t ? { id: now, name: t.name, tactics: t.tactics, url: t.url } : null;
};

export const techniqueInfo = (id) => {
  const now = current(id);
  const t = attack().techniques[now];
  if (!t) return null;
  const mitigations = t.mitigations.map((m) => ({ id: m, ...attack().mitigations[m] }));
  return { id: now, ...t, mitigations, moved_from: id === now ? null : id };
};

// how much of a case matches a set of techniques. the same technique counts fully, a sibling
// (same parent, such as password guessing and password spraying) half. each step of the case counts once
const overlap = (story, techniques) => {
  const steps = new Map();
  for (const ours of techniques) {
    const exact = story.techniques.find((t) => t.id === ours);
    const near = exact ?? story.techniques.find((t) => family(t.id) === family(ours));
    if (!near || steps.get(near.id)?.exact) continue;
    steps.set(near.id, { id: near.id, ours, exact: Boolean(exact), name: attack().techniques[near.id]?.name ?? near.id, how: near.how });
  }
  const shared = [...steps.values()].sort((a, b) => Number(b.exact) - Number(a.exact) || a.id.localeCompare(b.id));
  return { score: shared.reduce((sum, t) => sum + (t.exact ? 1 : 0.5), 0), shared };
};

const summary = (story) => ({
  id: story.id,
  name: story.name,
  first_seen: story.first_seen,
  last_seen: story.last_seen,
  groups: story.groups
});

export const similarCases = (techniques, limit = 5) => {
  const ours = [...new Set(techniques.map(current))];
  if (ours.length === 0) return [];
  return attack()
    .cases.map((story) => ({ ...summary(story), ...overlap(story, ours) }))
    .filter((c) => c.score > 0)
    .sort((a, b) => b.score - a.score || (b.first_seen ?? "").localeCompare(a.first_seen ?? ""))
    .slice(0, limit);
};

// techniques found here and not dismissed, to show which parts of a real attack would be recognized
const seenHere = async () => {
  const { rows } = await db.query("SELECT DISTINCT unnest(techniques) AS t FROM incidents WHERE status <> 'dismissed'");
  return rows.map((r) => current(r.t));
};

const tacticsOf = (story) => [...new Set(story.techniques.flatMap((t) => attack().techniques[t.id]?.tactics ?? []))];

export const listCases = async ({ q, technique }) => {
  const seen = await seenHere();
  const term = q?.toLowerCase();
  const wanted = technique && current(technique);
  const items = attack()
    .cases.filter((story) => !wanted || story.techniques.some((t) => t.id === wanted || family(t.id) === wanted))
    .filter((story) =>
      !term || [story.name, story.description, ...story.aliases, ...story.groups, ...story.software].some((v) => v.toLowerCase().includes(term))
    )
    .map((story) => ({
      ...summary(story),
      description: story.description,
      techniques: story.techniques.length,
      software: story.software.length,
      tactics: tacticsOf(story),
      seen_here: overlap(story, seen).shared.length
    }));
  return { about: about(), items };
};

export const fetchCase = async (id) => {
  const story = attack().cases.find((c) => c.id === id);
  if (!story) return null;
  const seen = new Set(await seenHere());
  const techniques = story.techniques.map((t) => {
    const info = attack().techniques[t.id];
    return {
      ...t,
      name: info?.name ?? t.id,
      tactics: info?.tactics ?? [],
      seen_here: seen.has(t.id) || [...seen].some((s) => family(s) === family(t.id))
    };
  });
  return { ...story, techniques, tactics: tacticsOf(story), notice: attack().notice };
};

export const fetchTechnique = async (id) => {
  const info = techniqueInfo(id);
  if (!info) return null;
  const used = attack()
    .cases.map((story) => ({ ...summary(story), how: story.techniques.find((t) => t.id === info.id)?.how }))
    .filter((c) => c.how);
  const related = attack()
    .cases.filter((story) => !story.techniques.some((t) => t.id === info.id))
    .filter((story) => story.techniques.some((t) => family(t.id) === family(info.id)))
    .map(summary);
  const ids = [info.id, ...Object.entries(attack().moved).filter(([, to]) => to === info.id).map(([from]) => from)];
  const { rows } = await db.query(
    `SELECT COUNT(*)::int AS incidents, COUNT(*) FILTER (WHERE status IN ('open', 'investigating'))::int AS active
     FROM incidents WHERE techniques && $1::text[]`,
    [ids]
  );
  const subtechniques = Object.entries(attack().techniques)
    .filter(([key]) => key !== info.id && family(key) === info.id)
    .map(([key, t]) => ({ id: key, name: t.name }));
  const parent = info.id.includes(".") ? briefTechnique(family(info.id)) : null;
  return { ...info, parent, subtechniques, cases: used, related_cases: related, here: rows[0], notice: attack().notice };
};
