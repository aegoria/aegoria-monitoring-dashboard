import { useEffect, useMemo, useState, type KeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";

import type { SearchHit } from "../lib/types";
import { useDebounced, useQuery } from "../lib/useQuery";

const TARGET: Record<SearchHit["kind"], (id: string) => string> = {
  incident: (id) => `/incidents/${id}`,
  alert: (id) => `/alerts?status=all&focus=${id}`,
  device: (id) => `/logs?device=${encodeURIComponent(id)}`,
  address: (id) => `/addresses/${id}`,
  case: (id) => `/cases/${id}`,
  group: (id) => `/groups/${id}`
};

// jump to a page, or to anything with a matching name, address or user
export default function Palette({ pages, onClose }: { pages: readonly { to: string; label: string }[]; onClose: () => void }) {
  const navigate = useNavigate();
  const [text, setText] = useState("");
  const [cursor, setCursor] = useState(0);
  const q = useDebounced(text.trim(), 150);
  const hits = useQuery<SearchHit[]>(q ? "/search" : null, { q });

  const options = useMemo(() => {
    const term = text.trim().toLowerCase();
    const found = pages
      .filter((p) => p.label.includes(term))
      .map((p) => ({ key: p.to, kind: "page", title: p.label, hint: "", to: p.to }));
    if (!term) return found;
    return [
      ...found,
      ...(hits.data ?? []).map((h) => ({
        key: `${h.kind}${h.id}`, kind: h.kind as string, title: h.title ?? h.id, hint: h.hint ?? "", to: TARGET[h.kind](h.id)
      }))
    ];
  }, [text, pages, hits.data]);
  const active = Math.min(cursor, options.length - 1);

  useEffect(() => {
    document.getElementById(`palette-${active}`)?.scrollIntoView({ block: "nearest" });
  }, [active]);

  const go = (to: string) => {
    onClose();
    navigate(to);
  };
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Escape") onClose();
    else if (e.key === "ArrowDown") setCursor(Math.min(active + 1, options.length - 1));
    else if (e.key === "ArrowUp") setCursor(Math.max(active - 1, 0));
    else if (e.key === "Enter" && options[active]) go(options[active].to);
    else return;
    e.preventDefault();
  };

  return (
    <>
      <div className="scrim" onClick={onClose} />
      <div className="palette" role="dialog" aria-modal="true" aria-label="search">
        <input autoFocus placeholder="search incidents, alerts, devices, addresses, real attacks" value={text} maxLength={120}
          role="combobox" aria-expanded="true" aria-controls="palette-list" aria-activedescendant={`palette-${active}`}
          onChange={(e) => { setText(e.target.value); setCursor(0); }} onKeyDown={onKeyDown} aria-label="search" />
        <ul id="palette-list" role="listbox">
          {options.map((o, i) => (
            <li key={o.key} id={`palette-${i}`} role="option" aria-selected={i === active}
              onMouseMove={() => setCursor(i)} onClick={() => go(o.to)}>
              <span className="label">{o.kind}</span>
              <span className="truncate">{o.title}</span>
              <span className="label">{o.hint}</span>
            </li>
          ))}
          {options.length === 0 && <li className="muted">{hits.loading || q !== text.trim() ? "searching" : "nothing found"}</li>}
        </ul>
      </div>
    </>
  );
}
