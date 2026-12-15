import { useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";

import { KillChain } from "../components/incident";
import { Empty, ErrorLine, Loading, PageHead, Segmented } from "../components/ui";
import { AttackNotice } from "../components/attack";
import { years } from "../lib/format";
import type { AttackAbout, CaseRow } from "../lib/types";
import { useDebounced, useQuery } from "../lib/useQuery";

// real attacks that were investigated and published, and how much of each this system would recognize
export default function Cases() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState(params.get("q") ?? "");
  const technique = params.get("technique") ?? "";
  const [show, setShow] = useState<"all" | "seen">("all");
  const q = useDebounced(search);
  const list = useQuery<{ about: AttackAbout; items: CaseRow[] }>("/cases", { q, technique });

  const rows = useMemo(
    () => (list.data?.items ?? []).filter((c) => show === "all" || c.seen_here > 0),
    [list.data, show]
  );
  const seen = list.data?.items.filter((c) => c.seen_here > 0).length ?? 0;

  return (
    <div className="page">
      <PageHead title="cases"
        meta={list.data ? `${list.data.items.length} real attacks, investigated and published / newest first` : "loading"} />
      <p className="prose lead">
        each of these happened. investigators took them apart and mitre recorded every step with the technique it used.
        compare them with what you see here: where a case shares techniques with your incidents, its story shows what
        tends to come next.
      </p>

      <div className="toolbar">
        <Segmented<"all" | "seen"> label="cases" value={show} onChange={setShow}
          options={[{ value: "all", label: "all", count: list.data?.items.length }, { value: "seen", label: "shares techniques with this system", count: seen }]} />
        <input className="input grow" placeholder="search names, groups, tools" value={search}
          onChange={(e) => setSearch(e.target.value)} aria-label="search cases" />
        {technique && (
          <button className="chip" onClick={() => { params.delete("technique"); setParams(params, { replace: true }); }}>
            uses {technique} ×
          </button>
        )}
      </div>

      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={8} />}
      {list.data && rows.length === 0 && <Empty title="no case matches">try another search, or show all.</Empty>}

      {rows.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>case</th>
                <th>when</th>
                <th>by</th>
                <th>stages</th>
                <th className="num">steps</th>
                <th className="num">seen here</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.id} className="clickable tall" tabIndex={0} onClick={() => navigate(`/cases/${c.id}`)}
                  onKeyDown={(e) => e.key === "Enter" && navigate(`/cases/${c.id}`)}>
                  <td className="fill">
                    <Link to={`/cases/${c.id}`} onClick={(e) => e.stopPropagation()}>{c.name}</Link>
                    <div className="sub truncate">{c.description}</div>
                  </td>
                  <td className="mono muted" style={{ width: 120 }}>{years(c.first_seen, c.last_seen)}</td>
                  <td className="muted" style={{ width: 150 }}>{c.groups.join(", ") || <span className="faint">unknown</span>}</td>
                  <td style={{ width: 150 }}><KillChain tactics={c.tactics} compact /></td>
                  <td className="mono num" style={{ width: 60 }}>{c.techniques}</td>
                  <td className="mono num" style={{ width: 90 }}>
                    {c.seen_here > 0 ? <span style={{ color: "var(--sev-high)" }}>{c.seen_here}</span> : <span className="faint">0</span>}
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
