import { useState } from "react";
import { useSearchParams } from "react-router-dom";

import { AttackNotice } from "../components/attack";
import { NamedLinks } from "../components/library";
import { Empty, ErrorLine, Loading, PageHead, Pager } from "../components/ui";
import type { LibraryPage } from "../lib/types";
import { useDebounced, useQuery } from "../lib/useQuery";

const LIMIT = 50;

// every published report the cases, groups and software are based on: who wrote it, when, about whom
export default function Library() {
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState(params.get("q") ?? "");
  const q = useDebounced(search);
  const year = params.get("year") ?? "";
  const subject = params.get("about") ?? "";
  const offset = Number(params.get("offset") ?? 0) || 0;
  const list = useQuery<LibraryPage>("/library", { q, year, about: subject, limit: LIMIT, offset });
  const set = (key: string, value: string) => {
    if (value) params.set(key, value);
    else params.delete(key);
    if (key !== "offset") params.delete("offset");
    setParams(params, { replace: true });
  };
  return (
    <div className="page">
      <PageHead title="library" meta={list.data ? `${list.data.total} published reports${subject ? ` about ${subject}` : ""} / newest first` : "loading"} />
      <p className="prose lead">
        the investigations and threat reports that mitre att&ck is built on, by security companies, governments and researchers.
        each one opens the original. use it to read how a group or an attack really worked.
      </p>
      <div className="toolbar">
        <input className="input grow" placeholder="search titles, authors, sites, groups" value={search}
          onChange={(e) => { setSearch(e.target.value); set("offset", ""); }} aria-label="search reports" />
        <select className="input" value={year} onChange={(e) => set("year", e.target.value)} aria-label="year">
          <option value="">every year</option>
          {list.data?.years.map((y) => <option key={y.year} value={y.year}>{y.year} ({y.reports})</option>)}
        </select>
        {subject && <button className="chip" onClick={() => set("about", "")}>about {subject} ×</button>}
      </div>
      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={8} />}
      {list.data && list.data.items.length === 0 && <Empty title="no report matches">try another search or year.</Empty>}
      {list.data && list.data.items.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead><tr><th>year</th><th>report</th><th>about</th></tr></thead>
              <tbody>
                {list.data.items.map((r) => (
                  <tr key={r.key}>
                    <td className="mono muted" style={{ width: 70 }}>{r.year ?? ""}</td>
                    <td>
                      <a href={r.url} target="_blank" rel="noreferrer noopener">{r.title}</a>
                      <div className="sub">{[r.by, r.date, r.site].filter(Boolean).join(" / ")}</div>
                    </td>
                    <td style={{ width: "34%" }}><NamedLinks items={r.about} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={(o) => set("offset", o ? String(o) : "")} />
        </>
      )}
      {list.data && <AttackNotice about={list.data.about} />}
    </div>
  );
}
