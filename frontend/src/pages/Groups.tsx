import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { AttackNotice } from "../components/attack";
import { KillChain } from "../components/incident";
import { Empty, ErrorLine, Loading, PageHead, Segmented } from "../components/ui";
import type { AttackAbout, GroupRow } from "../lib/types";
import { useDebounced, useQuery } from "../lib/useQuery";

// the groups behind real attacks, as mitre recorded them, and how much of what they do was seen here
export default function Groups() {
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const [show, setShow] = useState<"all" | "seen">("all");
  const q = useDebounced(search);
  const list = useQuery<{ about: AttackAbout; items: GroupRow[] }>("/groups", { q });
  const rows = useMemo(
    () => (list.data?.items ?? []).filter((g) => show === "all" || g.seen_here > 0).sort((a, b) =>
      show === "seen" ? b.seen_here - a.seen_here || a.name.localeCompare(b.name) : a.name.localeCompare(b.name)),
    [list.data, show]
  );
  const seen = list.data?.items.filter((g) => g.seen_here > 0).length ?? 0;
  return (
    <div className="page">
      <PageHead title="groups" meta={list.data ? `${list.data.items.length} groups behind real attacks / a to z` : "loading"} />
      <p className="prose lead">
        the groups that security researchers have followed for years, with the techniques each one is known to use and the reports
        that showed it. a group that uses the same techniques as one of your incidents is a place to read more, not proof of who it was.
      </p>
      <div className="toolbar">
        <Segmented<"all" | "seen"> label="groups" value={show} onChange={setShow}
          options={[{ value: "all", label: "all", count: list.data?.items.length }, { value: "seen", label: "uses techniques seen here", count: seen }]} />
        <input className="input grow" placeholder="search names and other names" value={search}
          onChange={(e) => setSearch(e.target.value)} aria-label="search groups" />
      </div>
      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={8} />}
      {list.data && rows.length === 0 && <Empty title="no group matches">try another name.</Empty>}
      {rows.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>group</th><th>stages</th><th className="num">techniques</th><th className="num">tools</th><th className="num">reports</th><th className="num">seen here</th></tr>
            </thead>
            <tbody>
              {rows.map((g) => (
                <tr key={g.id} className="clickable tall" tabIndex={0} onClick={() => navigate(`/groups/${g.id}`)}
                  onKeyDown={(e) => e.key === "Enter" && navigate(`/groups/${g.id}`)}>
                  <td className="fill">
                    <Link to={`/groups/${g.id}`} onClick={(e) => e.stopPropagation()}>{g.name}</Link>
                    {g.aliases.length > 0 && <span className="faint"> / {g.aliases.slice(0, 3).join(", ")}</span>}
                    <div className="sub truncate">{g.description}</div>
                  </td>
                  <td style={{ width: 150 }}><KillChain tactics={g.tactics} compact /></td>
                  <td className="mono num" style={{ width: 90 }}>{g.techniques}</td>
                  <td className="mono num" style={{ width: 60 }}>{g.software}</td>
                  <td className="mono num" style={{ width: 70 }}>{g.reports}</td>
                  <td className="mono num" style={{ width: 90 }}>
                    {g.seen_here > 0 ? <span style={{ color: "var(--sev-high)" }}>{g.seen_here}</span> : <span className="faint">0</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {list.data && <AttackNotice about={list.data.about} />}
    </div>
  );
}
