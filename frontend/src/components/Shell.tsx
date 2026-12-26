import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";

import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { connectLive, useLive } from "../lib/live";
import { useQuery } from "../lib/useQuery";
import type { StoppedSignIn, Summary, Webhook } from "../lib/types";
import Boundary from "./Boundary";
import Palette from "./Palette";
import { StoppedNotice } from "./Stopped";

const NAV = [
  { to: "/", label: "overview" },
  { to: "/incidents", label: "incidents" },
  { to: "/alerts", label: "alerts" },
  { to: "/attack", label: "techniques" },
  { to: "/cases", label: "cases" },
  { to: "/groups", label: "groups" },
  { to: "/library", label: "library" },
  { to: "/addresses", label: "addresses" },
  { to: "/logs", label: "logs" },
  { to: "/devices", label: "devices" },
  { to: "/reports", label: "reports" },
  { to: "/system", label: "system" }
];
const ADMIN_NAV = [...NAV, { to: "/team", label: "team" }, { to: "/webhooks", label: "webhooks" }];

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
  const { user, can, signOut } = useAuth();
  const pages = can("admin") ? ADMIN_NAV : NAV;
  const location = useLocation();
  const health = useHealth();
  const summary = useQuery<Summary>("/dashboard/summary").data;
  const stopped = useQuery<StoppedSignIn[]>("/auth/stopped").data ?? [];
  const webhooks = useQuery<Webhook[]>(can("admin") ? "/webhooks" : null).data ?? [];
  // what waits for somebody on a page
  const waiting: Record<string, number | undefined> = {
    "/incidents": summary?.active_incidents,
    "/alerts": summary?.open_alerts,
    "/team": new Set(stopped.map((s) => s.account_id).filter((id) => id !== user?.id)).size,
    // nobody would notice by themselves that no message comes
    "/webhooks": webhooks.filter((w) => w.problem && !w.paused).length
  };
  const live = useLive();
  const [searching, setSearching] = useState(false);

  useEffect(() => connectLive(), []);

  // ctrl k anywhere, or a slash outside of text fields
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const typing = e.target instanceof HTMLElement && e.target.closest("input, textarea, select");
      if ((e.key === "k" && (e.metaKey || e.ctrlKey)) || (e.key === "/" && !typing)) {
        e.preventDefault();
        setSearching(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="shell">
      <a href="#main" className="skip">skip to content</a>
      <aside className="rail">
        <div className="brand">
          <img src="/mark.png" alt="" />
          <div>
            <strong>aegoria</strong>
            <span className="label">telemetry console</span>
          </div>
        </div>

        <button className="rail-search" onClick={() => setSearching(true)} aria-label="search">
          <span>search</span>
          <kbd>/</kbd>
        </button>

        <nav className="nav" aria-label="primary">
          {pages.map((item, i) => (
            <NavLink key={item.to} to={item.to} end={item.to === "/"}>
              <span className="idx">{String(i + 1).padStart(2, "0")}</span>
              <span>{item.label}</span>
              {(waiting[item.to] ?? 0) > 0 && <span className="count">{waiting[item.to]}</span>}
            </NavLink>
          ))}
          <NavLink to="/account" className="small-only">account</NavLink>
        </nav>

        <div className="rail-foot">
          <div className="status-line" title="pages update by themselves while this is on">
            <span className={`dot ${live.connected ? "live" : ""}`} />
            <span className="label">{live.connected ? "live" : "reconnecting"}</span>
          </div>
          <div className="status-line">
            <span className={`dot ${health.api}`} />
            <span className="label">api {health.api}</span>
          </div>
          <div className="status-line">
            <span className={`dot ${health.db}`} />
            <span className="label">database {health.db}</span>
          </div>
          <div className="signed-in">
            <NavLink to="/account" className="who" title="your account">{user?.name}</NavLink>
            <button className="label" onClick={signOut}>sign out</button>
          </div>
        </div>
      </aside>

      <main className="main" id="main" tabIndex={-1}>
        <StoppedNotice items={stopped} />
        {/* keyed by the address, so moving to another page clears an error */}
        <Boundary key={location.pathname}><Outlet /></Boundary>
      </main>

      {searching && <Palette pages={[...pages, { to: "/account", label: "your account" }]} onClose={() => setSearching(false)} />}
    </div>
  );
}
