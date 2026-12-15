import { useCallback, useEffect, useState } from "react";

import { api, type ApiError } from "./api";
import { useLive } from "./live";

interface QueryState<T> {
  key: string | null;
  data: T | null;
  error: string | null;
  status: number | null;
}

type Params = Record<string, string | number | undefined | null>;

// loads a resource, aborts stale requests when inputs change, reloads when the api reports a change.
// what was loaded before stays on screen meanwhile.
// loading is derived: the request key differs from the key of the last settled result
export function useQuery<T>(path: string | null, params: Params = {}) {
  const [tick, setTick] = useState(0);
  const paramKey = JSON.stringify(params);
  const { version } = useLive();
  const requestKey = path ? `${path}?${paramKey}#${tick}.${version}` : null;
  const [state, setState] = useState<QueryState<T>>({ key: null, data: null, error: null, status: null });

  useEffect(() => {
    if (!path || !requestKey) return;
    const controller = new AbortController();
    api
      .get<T>(path, JSON.parse(paramKey) as Params, controller.signal)
      .then((data) => setState({ key: requestKey, data, error: null, status: 200 }))
      .catch((err: Error) => {
        if (err.name === "AbortError") return;
        setState((prev) => ({ ...prev, key: requestKey, error: err.message, status: (err as ApiError).status ?? null }));
      });
    return () => controller.abort();
  }, [path, paramKey, requestKey]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  const setData = useCallback((data: T) => setState((s) => ({ ...s, data })), []);
  return {
    data: state.data,
    error: state.error,
    // the server says the thing does not exist: retrying will not help
    missing: state.status === 404,
    loading: requestKey !== null && state.key !== requestKey,
    reload,
    setData
  };
}

// delays a fast changing value, used for search inputs
export function useDebounced<T>(value: T, ms = 300) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setDebounced(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return debounced;
}
