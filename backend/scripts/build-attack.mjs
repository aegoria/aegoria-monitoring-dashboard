// builds data/attack.json from one pinned release of mitre att&ck: every technique, the campaigns
// (real attacks that were investigated and published), the groups behind attacks and the software
// they use, each with the techniques it used, and the published reports all of that is based on.
// run it only to move to a newer release: change VERSION, COMMIT and SHA256 together.
//   node scripts/build-attack.mjs [a local copy of the release json]
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

const VERSION = "20.1";
const COMMIT = "a8db2f52eb933c9c99060c123e088b3326d3a607";
const SHA256 = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5";
const URL_ = `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/${COMMIT}/enterprise-attack/enterprise-attack-${VERSION}.json`;
const NOTICE =
  "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.";
// left out on purpose: entries that name vendors of tools used to build this project
const LEAVE_OUT = new Set(["C0062", "C0064", "S9045"]);

const raw = process.argv[2] ? await readFile(process.argv[2]) : Buffer.from(await (await fetch(URL_)).arrayBuffer());
const sum = createHash("sha256").update(raw).digest("hex");
if (sum !== SHA256) throw new Error(`checksum mismatch: got ${sum}, the release was changed or the download broke`);

const everything = JSON.parse(raw).objects;
const objects = everything.filter((o) => !o.revoked && !o.x_mitre_deprecated);
const byId = new Map(objects.map((o) => [o.id, o]));
const attackId = (o) => o.external_references?.find((r) => r.source_name === "mitre-attack")?.external_id;
const urlOf = (o) => o.external_references?.find((r) => r.source_name === "mitre-attack")?.url;

// "(Citation: x)" and markdown links read badly outside mitre's site
const clean = (text = "", max = 600) => {
  const plain = text
    .replace(/\(Citation:[^)]*\)/g, "")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/<\/?code>/g, "")
    .replace(/`/g, "")
    .replace(/[ \t]+/g, " ")
    .replace(/ ([.,;:])/g, "$1")
    .trim();
  const first = plain.split(/\n\s*\n/)[0].trim();
  return first.length > max ? `${first.slice(0, first.lastIndexOf(" ", max))} ...` : first;
};
const tactic = (phase) => phase.phase_name.replaceAll("-", " ");

const techniques = {};
for (const t of objects.filter((o) => o.type === "attack-pattern")) {
  const id = attackId(t);
  if (!id) continue;
  techniques[id] = {
    name: t.name.toLowerCase(),
    tactics: (t.kill_chain_phases ?? []).filter((p) => p.kill_chain_name === "mitre-attack").map(tactic),
    platforms: (t.x_mitre_platforms ?? []).map((p) => p.toLowerCase()),
    description: clean(t.description),
    url: urlOf(t),
    mitigations: []
  };
}

// techniques that att&ck renumbered. incidents stored before still name the old ids
const all = new Map(everything.map((o) => [o.id, o]));
const moved = {};
for (const r of everything.filter((o) => o.type === "relationship" && o.relationship_type === "revoked-by")) {
  const [from, to] = [all.get(r.source_ref), all.get(r.target_ref)];
  if (from?.type === "attack-pattern" && to?.type === "attack-pattern" && attackId(from) && attackId(to)) {
    moved[attackId(from)] = attackId(to);
  }
}

const references = new Map();
// the published reports behind an entry, kept once each and pointed to by key
const cite = (o) => {
  const keys = [];
  for (const r of o.external_references ?? []) {
    if (!r.url || r.source_name === "mitre-attack" || /attack\.mitre\.org/.test(r.url)) continue;
    const key = createHash("sha256").update(r.url).digest("hex").slice(0, 10);
    if (!references.has(key)) references.set(key, { key, ...citation(r), about: [] });
    references.get(key).about.push(attackId(o));
    keys.push(key);
  }
  return [...new Set(keys)];
};
// "Meyers, Adam. (2018, April 6). Meet ... . Retrieved September 29, 2021." into its parts
const citation = (r) => {
  const text = (r.description ?? "").replace(/\s+/g, " ").trim();
  const m = text.match(/^(.*?)\.?\s*\((\d{4})(?:,\s*([A-Za-z]+)(?:\s+(\d{1,2}))?)?\)\.\s*(.*?)(?:\.\s*Retrieved.*)?$/);
  let host = "";
  try {
    host = new URL(r.url).hostname.replace(/^www\./, "");
  } catch {
    // a broken url keeps an empty host
  }
  return {
    // some citations have no title of their own, only a retrieval date or the link
    title: (m?.[5] && !/^(retrieved\b|https?:)/i.test(m[5]) ? m[5] : r.source_name).replace(/\.$/, "").slice(0, 300),
    by: (m?.[1] ?? "").slice(0, 200),
    year: m ? Number(m[2]) : null,
    date: m?.[3] ? `${m[3]}${m[4] ? ` ${m[4]}` : ""}` : null,
    url: r.url,
    site: host
  };
};

const mitigations = {};
const cases = new Map();
for (const c of objects.filter((o) => o.type === "campaign")) {
  if (LEAVE_OUT.has(attackId(c))) continue;
  const refs = (c.external_references ?? []).filter((r) => r.url && r.source_name !== "mitre-attack");
  cases.set(c.id, {
    id: attackId(c),
    name: c.name,
    aliases: (c.aliases ?? []).filter((a) => a !== c.name),
    description: clean(c.description, 1200),
    first_seen: c.first_seen?.slice(0, 10) ?? null,
    last_seen: c.last_seen?.slice(0, 10) ?? null,
    url: urlOf(c),
    groups: [],
    software: [],
    techniques: [],
    references: refs.slice(0, 8).map((r) => ({ name: r.source_name, url: r.url })),
    reports: cite(c)
  });
}

const groups = new Map();
for (const g of objects.filter((o) => o.type === "intrusion-set")) {
  if (LEAVE_OUT.has(attackId(g))) continue;
  groups.set(g.id, {
    id: attackId(g),
    name: g.name,
    aliases: (g.aliases ?? []).filter((a) => a !== g.name),
    description: clean(g.description, 1200),
    url: urlOf(g),
    techniques: [],
    software: [],
    cases: [],
    references: cite(g)
  });
}
const software = new Map();
for (const t of objects.filter((o) => o.type === "malware" || o.type === "tool")) {
  if (LEAVE_OUT.has(attackId(t))) continue;
  software.set(t.id, {
    id: attackId(t),
    name: t.name,
    type: t.type,
    aliases: (t.x_mitre_aliases ?? []).filter((a) => a !== t.name),
    platforms: (t.x_mitre_platforms ?? []).map((p) => p.toLowerCase()),
    description: clean(t.description, 700),
    url: urlOf(t),
    techniques: [],
    groups: [],
    references: cite(t)
  });
}

for (const r of objects.filter((o) => o.type === "relationship")) {
  const source = byId.get(r.source_ref);
  const target = byId.get(r.target_ref);
  if (!source || !target) continue;
  const group = groups.get(r.source_ref);
  if (group && r.relationship_type === "uses" && target.type === "attack-pattern") {
    group.techniques.push({ id: attackId(target), how: clean(r.description, 300) });
  } else if (group && r.relationship_type === "uses" && software.has(r.target_ref)) {
    group.software.push(attackId(target));
    software.get(r.target_ref).groups.push(attackId(source));
  }
  const tool = software.get(r.source_ref);
  if (tool && r.relationship_type === "uses" && target.type === "attack-pattern") tool.techniques.push(attackId(target));
  if (r.relationship_type === "mitigates" && source.type === "course-of-action" && target.type === "attack-pattern") {
    const id = attackId(source);
    mitigations[id] = { name: source.name.toLowerCase(), url: urlOf(source) };
    techniques[attackId(target)]?.mitigations.push(id);
  }
  const story = cases.get(r.source_ref);
  if (!story) continue;
  if (r.relationship_type === "uses" && target.type === "attack-pattern") {
    story.techniques.push({ id: attackId(target), how: clean(r.description, 400) });
  } else if (r.relationship_type === "uses" && ["malware", "tool"].includes(target.type)) {
    story.software.push(target.name);
  } else if (r.relationship_type === "attributed-to" && target.type === "intrusion-set") {
    story.groups.push(target.name);
    groups.get(r.target_ref)?.cases.push(story.id);
  }
}

const byName = (a, b) => a.name.localeCompare(b.name);
const groupList = [...groups.values()]
  .filter((g) => g.techniques.length > 0)
  .map((g) => ({ ...g, techniques: g.techniques.sort((a, b) => a.id.localeCompare(b.id)), software: [...new Set(g.software)].sort() }))
  .sort(byName);
const softwareList = [...software.values()]
  .map((t) => ({ ...t, techniques: [...new Set(t.techniques)].sort(), groups: [...new Set(t.groups)].sort() }))
  .sort(byName);
const kept = new Set([...groupList, ...softwareList, ...[...cases.values()]].map((o) => o.id));
const reportList = [...references.values()]
  .map((r) => ({ ...r, about: [...new Set(r.about)].filter((id) => kept.has(id)).sort() }))
  .filter((r) => r.about.length > 0)
  .sort((a, b) => (b.year ?? 0) - (a.year ?? 0) || a.title.localeCompare(b.title));

const sorted = [...cases.values()]
  .filter((c) => c.techniques.length > 0)
  .map((c) => ({ ...c, techniques: c.techniques.sort((a, b) => a.id.localeCompare(b.id)), software: c.software.sort() }))
  .sort((a, b) => (b.first_seen ?? "").localeCompare(a.first_seen ?? ""));
for (const t of Object.values(techniques)) t.mitigations.sort();

const out = {
  version: VERSION,
  source: URL_,
  sha256: SHA256,
  notice: NOTICE,
  techniques,
  moved,
  mitigations,
  cases: sorted,
  groups: groupList,
  software: softwareList,
  reports: reportList
};
await writeFile(new URL("../data/attack.json", import.meta.url), `${JSON.stringify(out)}\n`);
console.log(
  `att&ck ${VERSION}: ${Object.keys(techniques).length} techniques, ${Object.keys(mitigations).length} mitigations, ` +
    `${sorted.length} cases, ${groupList.length} groups, ${softwareList.length} software, ${reportList.length} reports, ` +
    `${Object.keys(moved).length} moved`
);
