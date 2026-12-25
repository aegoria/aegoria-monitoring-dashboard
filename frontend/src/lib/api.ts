// thin fetch client: attaches the session token, turns errors into readable messages

const BASE = (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, "") || "/api";
const TOKEN_KEY = "aegoria.session";
const DEVICES_KEY = "aegoria.devices";

export class ApiError extends Error {
  status: number;
  // what is missing to sign in, when that is all that is wrong
  needs?: "code";
  constructor(status: number, message: string, needs?: "code") {
    super(message);
    this.status = status;
    this.needs = needs;
  }
}

// session storage: the token dies with the tab and is never shared across windows
export const session = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (token: string) => sessionStorage.setItem(TOKEN_KEY, token),
  clear: () => sessionStorage.removeItem(TOKEN_KEY)
};

// by this the api recognizes a browser that signed in to an account before, so that wrong guesses of somebody
// else do not count against its owner. it opens nothing by itself
const readDevices = (): Record<string, string> => {
  try {
    return JSON.parse(localStorage.getItem(DEVICES_KEY) ?? "{}") ?? {};
  } catch {
    return {};
  }
};
export const devices = {
  get: (username: string): string | undefined => readDevices()[username.toLowerCase()],
  set: (username: string, device: string) =>
    localStorage.setItem(DEVICES_KEY, JSON.stringify({ ...readDevices(), [username.toLowerCase()]: device }))
};

let onUnauthorized: () => void = () => {};
export const setUnauthorizedHandler = (fn: () => void) => {
  onUnauthorized = fn;
};

type Query = Record<string, string | number | undefined | null>;

export const withQuery = (path: string, query: Query = {}) => {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
};

export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (init.body) headers.set("Content-Type", "application/json");
  const token = session.get();
  if (token) headers.set("Authorization", `Bearer ${token}`);

  let response: Response;
  try {
    response = await fetch(`${BASE}${path}`, { ...init, headers });
  } catch (err) {
    if ((err as Error).name === "AbortError") throw err;
    throw new ApiError(0, "cannot reach the dashboard api");
  }

  const body = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401 && token) onUnauthorized();
    const message = (body && typeof body.error === "string" && body.error) || `request failed (${response.status})`;
    throw new ApiError(response.status, message, body?.needs);
  }
  return body as T;
}

// a response that stays open. the browser's EventSource cannot send the session token
export async function openStream(path: string, signal: AbortSignal) {
  const token = session.get();
  const response = await fetch(`${BASE}${path}`, { signal, headers: { Authorization: `Bearer ${token}` } });
  if (response.status === 401 && token) onUnauthorized();
  if (!response.ok || !response.body) throw new ApiError(response.status, "live updates unavailable");
  return response.body;
}

// a file the api writes, such as an incident report, read as text
export async function requestText(path: string): Promise<string> {
  const token = session.get();
  const response = await fetch(`${BASE}${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (response.status === 401 && token) onUnauthorized();
  if (!response.ok) throw new ApiError(response.status, `request failed (${response.status})`);
  return response.text();
}

export const api = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal) => request<T>(withQuery(path, query), { signal }),
  post: <T>(path: string, body: unknown) => request<T>(path, { method: "POST", body: JSON.stringify(body) }),
  patch: <T>(path: string, body: unknown) => request<T>(path, { method: "PATCH", body: JSON.stringify(body) }),
  delete: <T>(path: string) => request<T>(path, { method: "DELETE" })
};
