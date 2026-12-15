// pieces shared by the pages about groups, software and the published reports
import { Link } from "react-router-dom";

import type { Named, PublishedReport } from "../lib/types";

const PATHS = { group: "/groups", software: "/software", case: "/cases" } as const;

export function NamedLinks({ items }: { items: Named[] }) {
  if (items.length === 0) return <span className="faint">none recorded</span>;
  return (
    <div className="chips">
      {items.map((n) => <Link key={n.id} to={`${PATHS[n.kind]}/${n.id}`} className="chip">{n.name}</Link>)}
    </div>
  );
}

// the reports an entry is based on, newest first, each opening the original
export function ReportList({ reports }: { reports: PublishedReport[] }) {
  return (
    <ol className="library">
      {reports.map((r) => (
        <li key={r.key}>
          <span className="mono faint">{r.year ?? ""}</span>
          <span>
            <a href={r.url} target="_blank" rel="noreferrer noopener">{r.title}</a>
            <span className="sub">{[r.by, r.date, r.site].filter(Boolean).join(" / ")}</span>
          </span>
        </li>
      ))}
    </ol>
  );
}
