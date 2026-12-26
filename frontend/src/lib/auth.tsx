import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import { api, devices, session, setUnauthorizedHandler } from "./api";
import type { Role, User } from "./types";

// each may do everything the ones before it may. the api decides, this only keeps buttons away that would fail
const ROLES: Role[] = ["reader", "analyst", "admin"];

interface AuthState {
  user: User | null;
  checking: boolean;
  can: (role: Role) => boolean;
  signIn: (username: string, password: string, code?: string) => Promise<void>;
  signOut: () => void;
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);
const fetchMe = async () => (await api.get<{ user: User }>("/auth/me")).user;

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(() => session.get() !== null);

  const forget = useCallback(() => {
    session.clear();
    setUser(null);
  }, []);
  const refresh = useCallback(async () => setUser(await fetchMe()), []);

  // a stored token is only trusted after the server confirms it
  useEffect(() => {
    setUnauthorizedHandler(forget);
    if (!session.get()) return;
    fetchMe()
      .then(setUser)
      .catch(() => session.clear())
      .finally(() => setChecking(false));
  }, [forget]);

  const signIn = useCallback(async (username: string, password: string, code?: string) => {
    const res = await api.post<{ token: string; user: User; device: string }>("/auth/login", {
      username, password, code, device: devices.get(username)
    });
    session.set(res.token);
    devices.set(username, res.device);
    setUser(res.user);
  }, []);

  // the session has to end on the server as well. if that cannot be reached it ends there by itself later
  const signOut = useCallback(() => {
    api.post("/auth/logout", {}).catch(() => {});
    forget();
  }, [forget]);

  const value = useMemo(() => {
    const can = (role: Role) => user !== null && ROLES.indexOf(user.role) >= ROLES.indexOf(role);
    return { user, checking, can, signIn, signOut, refresh };
  }, [user, checking, signIn, signOut, refresh]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
