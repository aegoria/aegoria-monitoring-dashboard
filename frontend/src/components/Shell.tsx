import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";

import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useQuery } from "../lib/useQuery";
import type { Summary } from "../lib/types";

const NAV = [
  { to: "/", label: "overview" },
  { to: "/alerts", label: "alerts", badge: true },
  { to: "/logs", label: "logs" },
  { to: "/devices", label: "devices" },
  { to: "/reports", label: "reports" },
  { to: "/system", label: "system" }
];

type Health = "up" | "down" | "checking";

// polls the api health endpoint so a dead backend or database is visible at a glance
function useHealth() {
  const [state, setState] = useState<{ api: Health; db: Health }>({ api: "checking", db: "checking" });
  useEffect(() => {
    let alive = true;
    const check = () =>
      api
        .get<{ database: boolean }>("/health")
        .then((h) => alive && setState({ api: "up", db: h.database ? "up" : "down" }))
        .catch((err) => alive && setState({ api: err.status === 503 ? "up" : "down", db: "down" }));
    check();
    const id = setInterval(check, 30_000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, []);
  return state;
}

export default function Shell() {
  const { user, signOut } = useAuth();
  const health = useHealth();
  const summary = useQuery<Summary>("/dashboard/summary");
  const openAlerts = summary.data?.open_alerts ?? 0;

  return (
    <div className="shell">
      <aside className="rail">
        <div className="brand">
          <img src="/mark.png" alt="" />
          <div>
            <strong>aegoria</strong>
            <span className="label">telemetry console</span>
          </div>
        </div>

        <nav className="nav" aria-label="primary">
          {NAV.map((item, i) => (
            <NavLink key={item.to} to={item.to} end={item.to === "/"}>
              <span className="idx">{String(i + 1).padStart(2, "0")}</span>
              <span>{item.label}</span>
              {item.badge && openAlerts > 0 && <span className="count">{openAlerts}</span>}
            </NavLink>
          ))}
        </nav>

        <div className="rail-foot">
          <div className="status-line">
            <span className={`dot ${health.api}`} />
            <span className="label">api {health.api}</span>
          </div>
          <div className="status-line">
            <span className={`dot ${health.db}`} />
            <span className="label">database {health.db}</span>
          </div>
          <div>
            <div style={{ fontSize: 13 }}>{user?.name}</div>
            <button className="label" onClick={signOut}
              style={{ background: "none", border: 0, padding: 0, marginTop: 6, cursor: "pointer" }}>
              sign out
            </button>
          </div>
        </div>
      </aside>

      <main className="main">
        <Outlet />
      </main>
    </div>
  );
}
