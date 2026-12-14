import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api as defaultApi, ApiError, type ApiClient } from "../api/client";
import type { Project, User } from "../api/types";

export type AuthStatus = "loading" | "unavailable" | "anonymous" | "authenticated";

export interface Auth {
  status: AuthStatus;
  user: User | null;
  api: ApiClient;
  isAdmin: boolean;
  login: (username: string, password: string) => Promise<User>;
  logout: () => Promise<void>;
  /** Drop the local session after the server rejected the token. */
  expire: () => void;
}

/** True when a project role may triage, run jobs and manage schedules, settings, members and project tokens.
 * Pass the role the server reports for the project (`Project.role`), never memberships kept from sign-in:
 * those go stale when an administrator changes the role. */
export function maintains(role: Project["role"]): boolean {
  return role === "admin" || role === "maintainer";
}

const AuthContext = createContext<Auth | null>(null);

export function AuthProvider({ children, client = defaultApi, initialUser }: { children: ReactNode; client?: ApiClient; initialUser?: User }) {
  const [user, setUser] = useState<User | null>(initialUser ?? null);
  const [status, setStatus] = useState<AuthStatus>(initialUser ? "authenticated" : "loading");

  useEffect(() => {
    if (status !== "loading" || initialUser) return;
    if (!client.getToken()) {
      setStatus("anonymous");
      return;
    }
    let cancelled = false;
    client.me().then(
      (me) => {
        if (cancelled) return;
        setUser(me);
        setStatus("authenticated");
      },
      (reason: unknown) => {
        if (cancelled) return;
        // The API client clears the token on 401. Other failures leave the session unverified.
        setStatus(reason instanceof ApiError && reason.status === 401 ? "anonymous" : "unavailable");
      },
    );
    return () => {
      cancelled = true;
    };
  }, [client, initialUser, status]);

  const login = useCallback(
    async (username: string, password: string) => {
      const result = await client.login(username, password);
      let me = result.user;
      try {
        me = await client.me();
      } catch (reason) {
        if (reason instanceof ApiError && reason.status === 401) throw reason;
        // The login response already carries the user; memberships load on the next visit.
      }
      setUser(me);
      setStatus("authenticated");
      return me;
    },
    [client],
  );

  const logout = useCallback(async () => {
    try {
      await client.logout();
    } finally {
      setUser(null);
      setStatus("anonymous");
    }
  }, [client]);

  const expire = useCallback(() => {
    client.clearToken();
    setUser(null);
    setStatus("anonymous");
  }, [client]);

  const value = useMemo<Auth>(
    () => ({ status, user, api: client, isAdmin: user?.role === "admin", login, logout, expire }),
    [status, user, client, login, logout, expire],
  );

  if (status === "unavailable") {
    return (
      <main className="login" id="main">
        <div className="card login-card">
          <h1>Could not verify your session</h1>
          <p role="alert">Your session is saved. Check your connection and try again.</p>
          <button type="button" className="btn btn-primary" onClick={() => setStatus("loading")}>
            Retry
          </button>
        </div>
      </main>
    );
  }

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): Auth {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside AuthProvider");
  return value;
}
