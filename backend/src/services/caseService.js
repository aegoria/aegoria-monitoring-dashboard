// real attacks that were investigated and published, from mitre att&ck (data/attack.json, built by
// scripts/build-attack.mjs). read once, kept in memory: it never changes while the api runs
import { readFileSync } from "node:fs";

import db from "../db/db.js";

let data;
const attack = () => (data ??= JSON.parse(readFileSync(new URL("../../data/attack.json", import.meta.url), "utf8")));

// att&ck renumbers techniques now and then. incidents keep the id they were stored with
export const current = (id) => attack().moved[id] ?? id;
const family = (id) => id.split(".")[0];

// the stages of an attack in att&ck's order, and the techniques the rust engine can find in logs
// (aegoria-rust src/detect/mitre.rs). a technique outside that list cannot be seen by this system
const STAGES = [
  "reconnaissance", "resource development", "initial access", "execution", "persistence",
  "privilege escalation", "stealth", "defense impairment", "credential access", "discovery",
  "lateral movement", "collection", "command and control", "exfiltration", "impact"
];
const DETECTS = new Set([
  "T1003.008", "T1036", "T1046", "T1053.003", "T1059", "T1059.001", "T1059.004", "T1070.003", "T1078", "T1078.003",
  "T1098", "T1098.004", "T1105", "T1110", "T1110.001", "T1110.002", "T1110.003", "T1136.001", "T1190",
  "T1505.003", "T1548.003", "T1571", "T1589", "T1595", "T1595.002", "T1595.003", "T1685.006", "T1686"
]);
const detectable = (id) => DETECTS.has(id) || DETECTS.has(family(id));
const stageOf = (id) => {
  const found = (attack().techniques[id]?.tactics ?? []).map((t) => STAGES.indexOf(t)).filter((i) => i >= 0);
  return found.length ? Math.min(...found) : -1;
};
const nameOf = (id) => attack().techniques[id]?.name ?? id;

export const about = () => {
  const { version, source, notice, cases, groups, software, reports } = attack();
  return {
    version,
    source,
    notice,
    cases: cases.length,
    groups: groups.length,
    software: software.length,
    reports: reports.length,
    techniques: Object.keys(attack().techniques).length
  };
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
  const groups = lookup()
    .groups.filter((g) => g.techniques.some((x) => x.id === info.id))
    .map((g) => ({ id: g.id, name: g.name }));
  return { ...info, parent, subtechniques, cases: used, related_cases: related, groups, here: rows[0], notice: attack().notice };
};

// threat groups, the software they use and the published reports behind both, from the same att&ck data

const kindOf = (id) => ({ G: "group", S: "software", C: "case" })[id[0]];
const lookup = () => {
  const a = attack();
  a.index ??= new Map([...a.groups, ...a.software, ...a.cases].map((o) => [o.id, o]));
  a.reportIndex ??= new Map(a.reports.map((r) => [r.key, r]));
  return a;
};
const named = (id) => {
  const o = lookup().index.get(id);
  return o ? { id, name: o.name, kind: kindOf(id) } : null;
};
const reportsOf = (keys) => keys.map((k) => lookup().reportIndex.get(k)).filter(Boolean)
  .map(({ about: _a, ...r }) => r)
  .sort((a, b) => (b.year ?? 0) - (a.year ?? 0));

const groupTechniques = (group) => group.techniques.map((t) => t.id);
const groupOverlap = (group, techniques) => overlap({ techniques: group.techniques }, techniques);

// groups known to use the same techniques. many groups use common ones, so this is a lead, never a name
export const similarGroups = (techniques, limit = 5) => {
  const ours = [...new Set(techniques.map(current))];
  if (ours.length === 0) return [];
  return lookup()
    .groups.map((g) => ({ id: g.id, name: g.name, aliases: g.aliases.slice(0, 4), ...groupOverlap(g, ours) }))
    .filter((g) => g.score > 0)
    .sort((a, b) => b.score - a.score || a.name.localeCompare(b.name))
    .slice(0, limit);
};

// what the real attacks and groups that did the same went on to do: techniques from later stages that
// this incident does not have yet. the ones this system can see are worth looking for in the logs
export const leads = (techniques, seenNearby = new Set(), limit = 8) => {
  const ours = [...new Set(techniques.map(current))];
  if (ours.length === 0) return [];
  const furthest = Math.max(...ours.map(stageOf));
  const sources = [
    ...similarCases(ours, 5).map((c) => ({ name: c.name, steps: lookup().index.get(c.id).techniques })),
    ...similarGroups(ours, 5).map((g) => ({ name: g.name, steps: lookup().index.get(g.id).techniques }))
  ];
  const found = new Map();
  for (const source of sources) {
    for (const step of source.steps) {
      if (ours.some((t) => t === step.id || family(t) === family(step.id))) continue;
      const stage = stageOf(step.id);
      if (stage <= furthest) continue;
      const lead = found.get(step.id) ?? { id: step.id, name: nameOf(step.id), stage: STAGES[stage], by: [], how: step.how };
      if (!lead.by.includes(source.name)) lead.by.push(source.name);
      found.set(step.id, lead);
    }
  }
  return [...found.values()]
    .map((l) => ({ ...l, detectable: detectable(l.id), seen_nearby: seenNearby.has(l.id) || [...seenNearby].some((s) => family(s) === family(l.id)) }))
    .sort((a, b) => b.by.length - a.by.length || Number(b.detectable) - Number(a.detectable) || STAGES.indexOf(a.stage) - STAGES.indexOf(b.stage))
    .slice(0, limit);
};

export const listGroups = async ({ q }) => {
  const seen = await seenHere();
  const term = q?.toLowerCase();
  const items = lookup()
    .groups.filter((g) => !term || [g.name, g.description, ...g.aliases].some((v) => v.toLowerCase().includes(term)))
    .map((g) => ({
      id: g.id,
      name: g.name,
      aliases: g.aliases.slice(0, 6),
      description: g.description,
      techniques: g.techniques.length,
      software: g.software.length,
      reports: g.references.length,
      tactics: [...new Set(groupTechniques(g).flatMap((t) => attack().techniques[t]?.tactics ?? []))],
      seen_here: groupOverlap(g, seen).shared.length
    }));
  return { about: about(), items };
};

export const fetchGroup = async (id) => {
  const group = lookup().groups.find((g) => g.id === id);
  if (!group) return null;
  const seen = await seenHere();
  const techniques = group.techniques.map((t) => ({
    ...t,
    name: nameOf(t.id),
    tactics: attack().techniques[t.id]?.tactics ?? [],
    seen_here: seen.some((s) => s === t.id || family(s) === family(t.id)),
    detectable: detectable(t.id)
  }));
  return {
    ...group,
    techniques,
    tactics: [...new Set(techniques.flatMap((t) => t.tactics))],
    software: group.software.map(named).filter(Boolean),
    cases: group.cases.map(named).filter(Boolean),
    references: reportsOf(group.references),
    notice: attack().notice
  };
};

export const fetchSoftware = async (id) => {
  const tool = lookup().software.find((t) => t.id === id);
  if (!tool) return null;
  const seen = await seenHere();
  return {
    ...tool,
    techniques: tool.techniques.map((t) => ({
      id: t,
      name: nameOf(t),
      tactics: attack().techniques[t]?.tactics ?? [],
      seen_here: seen.some((s) => s === t || family(s) === family(t))
    })),
    groups: tool.groups.map(named).filter(Boolean),
    references: reportsOf(tool.references),
    notice: attack().notice
  };
};

// the published reports: who wrote them, when, and what they are about
export const listReports = ({ q, year, about: subject }, { limit, offset }) => {
  const term = q?.toLowerCase();
  const all = lookup().reports;
  const matching = all.filter(
    (r) =>
      (!year || r.year === year) &&
      (!subject || r.about.includes(subject)) &&
      (!term ||
        [r.title, r.by, r.site].some((v) => v?.toLowerCase().includes(term)) ||
        r.about.some((id) => named(id)?.name.toLowerCase().includes(term)))
  );
  const years = {};
  for (const r of all) if (r.year) years[r.year] = (years[r.year] ?? 0) + 1;
  return {
    about: about(),
    total: matching.length,
    limit,
    offset,
    years: Object.entries(years).map(([y, n]) => ({ year: Number(y), reports: n })).sort((a, b) => b.year - a.year),
    items: matching.slice(offset, offset + limit).map((r) => ({ ...r, about: r.about.map(named).filter(Boolean) }))
  };
};
