import { Link, useNavigate, useParams } from "react-router-dom";

import { DistributionBars } from "../components/charts";
import { ErrorLine, Loading, PageHead, Section, Severity, Status } from "../components/ui";
import { fmtDateTime, fmtDay, fmtNumber, fmtSpan } from "../lib/format";
import type { AddressDetail as Detail } from "../lib/types";
import { useQuery } from "../lib/useQuery";

// everything one address did: which accounts it tried, when, and which incidents it is part of
export default function AddressDetail() {
  const navigate = useNavigate();
  const { ip = "" } = useParams();
  const valid = /^[0-9a-fA-F:.]{2,64}$/.test(ip);
  const query = useQuery<Detail>(valid ? `/addresses/${ip}` : null);
  const a = query.data;

  if (!valid) return <div className="page"><ErrorLine message="that is not an ip address" /></div>;

  return (
    <div className="page">
      <PageHead title={ip} meta={a ? <>{a.successes > 0 ? "got in" : "never got in"} / <Link to="/addresses">all addresses</Link></> : "loading"} />
      {query.error && <ErrorLine message={query.error} onRetry={query.reload} />}
      {!a && query.loading && <Loading rows={6} />}

      {a && (
        <>
          <div className="stats">
            <div className="stat"><div className="label">attempts</div><div className="value">{fmtNumber(a.events)}</div>
              <div className="sub">{fmtNumber(a.failures)} failed</div></div>
            <div className="stat"><div className="label">got in</div><div className="value">{fmtNumber(a.successes)}</div>
              <div className="sub">{a.successes > 0 ? "times" : "never"}</div></div>
            <div className="stat"><div className="label">accounts tried</div><div className="value">{fmtNumber(a.accounts)}</div>
              <div className="sub">on {a.hosts.join(", ")}</div></div>
            <div className="stat"><div className="label">active for</div><div className="value">{fmtSpan(a.first_seen, a.last_seen)}</div>
              <div className="sub">{fmtDay(a.first_seen)} to {fmtDay(a.last_seen)}</div></div>
          </div>

          <div className="grid section">
            <Section title="accounts tried" aside="most first" className="span-6">
              <DistributionBars data={a.account_names.map((n) => [n.successes > 0 ? `${n.username} (got in)` : n.username, n.attempts])} />
            </Section>
            <Section title="per day" className="span-6">
              <DistributionBars data={a.days.map((d) => [fmtDay(d.day), d.total])} />
            </Section>
          </div>

          {a.incidents.length > 0 && (
            <Section title="incidents" className="section">
              <div className="table-wrap" style={{ borderTop: 0 }}>
                <table>
                  <tbody>
                    {a.incidents.map((i) => (
                      <tr key={i.id} className="clickable" tabIndex={0} onClick={() => navigate(`/incidents/${i.id}`)}
                        onKeyDown={(e) => e.key === "Enter" && navigate(`/incidents/${i.id}`)}>
                        <td style={{ width: 120 }}><Severity level={i.severity} /></td>
                        <td className="mono num" style={{ width: 50 }}>{i.score}</td>
                        <td className="truncate">{i.title}</td>
                        <td className="mono muted" style={{ width: 170 }}>{fmtDateTime(i.last_seen)}</td>
                        <td style={{ width: 120 }}><Status status={i.status} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Section>
          )}

          <Section title="what it did" aside={`newest ${a.recent.length}`} className="section">
            <ol className="timeline">
              {a.recent.map((e) => (
                <li key={e.id}>
                  <span className="mono faint">{fmtDateTime(e.timestamp)}</span>
                  <span className="label">{e.outcome ?? "event"} / {e.device_id}</span>
                  <span className="mono" style={{ overflowWrap: "anywhere" }}>{e.raw_log ?? e.summary}</span>
                </li>
              ))}
            </ol>
          </Section>
        </>
      )}
    </div>
  );
}
