import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { Empty, ErrorLine, Loading, PageHead, Pager, Segmented } from "../components/ui";
import { requestText } from "../lib/api";
import { downloadFile, fmtDateTime, fmtNumber, fmtSpan } from "../lib/format";
import type { Address, Page } from "../lib/types";
import { useDebounced, useQuery } from "../lib/useQuery";

const LIMIT = 50;

// every address that logged in or tried to, those that got in first
export default function Addresses() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const gotIn = params.get("got_in") === "true";
  const [failed, setFailed] = useState<string | null>(null);
  // a text file for a firewall: one address a line, with the reason as a comment
  const blocklist = async () => {
    setFailed(null);
    try {
      downloadFile("blocklist.txt", await requestText("/addresses/blocklist"), "text/plain");
    } catch (err) {
      setFailed((err as Error).message);
    }
  };
  const [search, setSearch] = useState(params.get("q") ?? "");
  const q = useDebounced(search);
  const [offset, setOffset] = useState(0);
  const list = useQuery<Page<Address>>("/addresses", { q, got_in: gotIn ? "true" : undefined, limit: LIMIT, offset });

  return (
    <div className="page">
      <PageHead title="addresses" meta={list.data ? `${fmtNumber(list.data.total)} addresses / those that got in first` : "loading"}
        actions={<button className="btn" onClick={() => void blocklist()} title="addresses with 10 or more failed logins that never got in, and those of real attacks">blocklist</button>} />

      <div className="toolbar">
        <Segmented<"all" | "in"> label="addresses" value={gotIn ? "in" : "all"}
          onChange={(v) => { setParams(v === "in" ? { got_in: "true" } : {}, { replace: true }); setOffset(0); }}
          options={[{ value: "all", label: "all" }, { value: "in", label: "got in" }]} />
        <input className="input grow" placeholder="search an address" value={search}
          onChange={(e) => { setSearch(e.target.value); setOffset(0); }} aria-label="search addresses" />
      </div>

      {failed && <ErrorLine message={failed} />}
      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={8} />}
      {list.data && list.data.items.length === 0 && (
        <Empty title={search || gotIn ? "no address matches" : "no addresses yet"}>
          {search || gotIn ? "try another search." : "addresses appear once logins, or attempts, have been seen."}
        </Empty>
      )}

      {list.data && list.data.items.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>address</th>
                  <th>got in</th>
                  <th className="num">attempts</th>
                  <th className="num">failed</th>
                  <th className="num">accounts</th>
                  <th>hosts</th>
                  <th className="num">incidents</th>
                  <th>active for</th>
                  <th>last seen (utc)</th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((a) => (
                  <tr key={a.ip} className="clickable" tabIndex={0} onClick={() => navigate(`/addresses/${a.ip}`)}
                    onKeyDown={(e) => e.key === "Enter" && navigate(`/addresses/${a.ip}`)}>
                    <td className="mono" style={{ color: "var(--ink)" }}>{a.ip}</td>
                    <td>{a.successes > 0 ? <span className="label" style={{ color: "var(--sev-high)" }}>yes, {a.successes}x</span> : <span className="faint">no</span>}</td>
                    <td className="mono num">{fmtNumber(a.events)}</td>
                    <td className="mono num">{fmtNumber(a.failures)}</td>
                    <td className="mono num">{fmtNumber(a.accounts)}</td>
                    <td className="muted truncate" style={{ maxWidth: 200 }}>{a.hosts.join(", ")}</td>
                    <td className="mono num">{a.incidents > 0 ? a.incidents : <span className="faint">0</span>}</td>
                    <td className="mono muted">{fmtSpan(a.first_seen, a.last_seen)}</td>
                    <td className="mono muted">{fmtDateTime(a.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
        </>
      )}
    </div>
  );
}
