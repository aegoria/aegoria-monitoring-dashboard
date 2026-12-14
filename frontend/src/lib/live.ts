import { useSyncExternalStore } from "react";

import { openStream } from "./api";

// listens to the api's live stream. it only says that something changed, so every query on screen
// reloads itself when `version` moves. see useQuery

interface LiveState {
  connected: boolean;
  version: number;
}

let state: LiveState = { connected: false, version: 0 };
const listeners = new Set<() => void>();
const set = (next: Partial<LiveState>) => {
  state = { ...state, ...next };
  listeners.forEach((notify) => notify());
};

// during an attack updates arrive every second, reloading that often would make the page hard to read
const MIN_GAP_MS = 1500;
let pending: ReturnType<typeof setTimeout> | null = null;
let lastBump = 0;
const bump = () => {
  if (pending) return;
  pending = setTimeout(() => {
    pending = null;
    lastBump = Date.now();
    set({ version: state.version + 1 });
  }, Math.max(0, lastBump + MIN_GAP_MS - Date.now()));
};

// keeps a stream open until the returned function is called
export function connectLive() {
  const controller = new AbortController();
  const { signal } = controller;

  const run = async () => {
    let retry = 1000;
    let missed = false; // after a gap anything may have changed
    while (!signal.aborted) {
      try {
        const reader = (await openStream("/live", signal)).pipeThrough(new TextDecoderStream()).getReader();
        set({ connected: true });
        if (missed) bump();
        retry = 1000;
        let buffer = "";
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += value;
          const messages = buffer.split("\n\n");
          buffer = messages.pop() ?? "";
          if (messages.some((m) => m.startsWith("event: ") && !m.startsWith("event: hello"))) bump();
        }
      } catch {
        // the reason does not matter, the answer is always to try again
      }
      missed = true;
      set({ connected: false });
      await new Promise((resolve) => setTimeout(resolve, retry));
      retry = Math.min(retry * 2, 30_000);
    }
  };
  void run();
  return () => controller.abort();
}

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => void listeners.delete(listener);
};

export const useLive = () => useSyncExternalStore(subscribe, () => state);
