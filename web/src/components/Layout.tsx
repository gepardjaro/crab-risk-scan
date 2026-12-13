import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Link, NavLink, Navigate, Outlet, useLocation, useNavigate, useOutletContext, useParams } from "react-router";
import type { Project } from "../api/types";
import { maintains, useAuth } from "../auth/AuthContext";
import { useAsync } from "../lib/useAsync";
import { ErrorMessage, Loading, Notice } from "./ui";

type Theme = "system" | "light" | "dark";
const THEME_KEY = "crab.theme";

function useTheme(): [Theme, (theme: Theme) => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    const stored = typeof localStorage === "undefined" ? null : localStorage.getItem(THEME_KEY);
    return stored === "light" || stored === "dark" ? stored : "system";
  });
  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") {
      root.removeAttribute("data-theme");
      localStorage.removeItem(THEME_KEY);
    } else {
      root.setAttribute("data-theme", theme);
      localStorage.setItem(THEME_KEY, theme);
    }
  }, [theme]);
  return [theme, setTheme];
}

/** Redirect anonymous users to the login page, remembering where they were. */
export function RequireAuth() {
  const { status } = useAuth();
  const location = useLocation();
  if (status === "loading") return <Loading label="Checking session" />;
  if (status === "anonymous") {
    const next = `${location.pathname}${location.search}`;
    return <Navigate to={`/login?next=${encodeURIComponent(next)}`} replace />;
  }
  return <Outlet />;
}

export function RequireAdmin() {
  const { isAdmin } = useAuth();
  if (!isAdmin) {
    return (
      <div className="alert alert-error" role="alert">
        This page is available to administrators only.
      </div>
    );
  }
  return <Outlet />;
}

export function AppLayout() {
  const { user, isAdmin, logout } = useAuth();
  const navigate = useNavigate();
  const [theme, setTheme] = useTheme();
  return (
    <div className="app">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header className="topbar">
        <Link to="/" className="brand">
          CRAB
        </Link>
        <nav aria-label="Main">
          <NavLink to="/" end>
            Dashboard
          </NavLink>
          <NavLink to="/projects">Projects</NavLink>
          {isAdmin ? (
            <>
              <NavLink to="/admin/users">Users</NavLink>
              <NavLink to="/admin/tokens">Service tokens</NavLink>
              <NavLink to="/admin/workers">Workers and jobs</NavLink>
            </>
          ) : null}
        </nav>
        <div className="topbar-end">
          <label className="theme-select">
            <span className="visually-hidden">Theme</span>
            <select value={theme} onChange={(event) => setTheme(event.target.value as Theme)}>
              <option value="system">System theme</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </label>
          <span className="user-name" title={user?.role}>
            {user?.username}
          </span>
          <button
            type="button"
            className="btn"
            onClick={async () => {
              await logout();
              navigate("/login", { replace: true });
            }}
          >
            Sign out
          </button>
        </div>
      </header>
      <main id="main" className="content">
        <Outlet />
      </main>
    </div>
  );
}

export interface ProjectContext {
  project: Project;
  canMaintain: boolean;
  /** Read the project again. With `reopen`, the page also closes until the answer arrives: for a change that
   * can take the caller's access, so the page does not go on with the controls and requests of the old role.
   * Called once another page of the project is open, it refreshes that page in place; once another project
   * is open, it does nothing. */
  reloadProject: (options?: { reopen?: boolean }) => void;
}

export function useProject(): ProjectContext {
  return useOutletContext<ProjectContext>();
}

/** Project pages whose requests need the maintainer role. Viewers who open one by URL get a notice instead. */
export function RequireMaintainer() {
  const context = useProject();
  if (!context.canMaintain) {
    return (
      <Notice>
        This page is available to project maintainers. <Link to={`/projects/${encodeURIComponent(context.project.key)}`}>Go to the project overview</Link>
      </Notice>
    );
  }
  return <Outlet context={context} />;
}

export function ProjectLayout() {
  const { key = "" } = useParams();
  const { pathname } = useLocation();
  const { api } = useAuth();
  // Tabs and controls follow the caller's role, which an administrator can change at any time. Every page
  // opened is a visit of its own, also one that browser history returns to: the project is read again for
  // each visit, and the page mounts only with its own visit's answer, never with an earlier role or error.
  const [visit, setVisit] = useState({ key, pathname, id: 0, recheck: false });
  if (visit.key !== key || visit.pathname !== pathname) setVisit({ key, pathname, id: visit.id + 1, recheck: false });
  const { data, reload } = useAsync(
    () =>
      api.project(key).then(
        (project) => ({ visit: visit.id, project, error: null }),
        (error: unknown) => ({ visit: visit.id, project: null, error }),
      ),
    [visit.id],
  );
  // The visit on screen, for pages that call reloadProject after awaiting a request. Updated during the
  // commit, so no request that settles after a navigation sees the previous visit.
  const shown = useRef(visit);
  useLayoutEffect(() => {
    shown.current = visit;
  }, [visit]);
  const reloadProject = useCallback(
    (options?: { reopen?: boolean }) => {
      const now = shown.current;
      if (now.key !== visit.key) return;
      if (options?.reopen && now.id === visit.id) setVisit({ ...now, id: now.id + 1, recheck: true });
      else reload();
    },
    [visit, reload],
  );
  const current = data?.visit === visit.id ? data : undefined;
  if (current?.error) return <ErrorMessage error={current.error} />;
  // Until the visit's answer arrives, the header shows the project as last read, but while the role is read
  // again after a change that can take access, the tabs offer only what every member can read.
  const project = current?.project ?? (data?.project?.key === key ? data.project : null);
  if (!project) return <Loading />;
  const maintain = maintains(project.role) && (current !== undefined || !visit.recheck);
  const base = `/projects/${encodeURIComponent(key)}`;
  const context: ProjectContext = { project, canMaintain: maintain, reloadProject };
  return (
    <div>
      <div className="page-header">
        <p className="breadcrumb">
          <Link to="/projects">Projects</Link> / <span className="mono">{project.key}</span>
        </p>
        <h1>{project.name}</h1>
      </div>
      <nav className="tabs" aria-label="Project">
        <NavLink to={base} end>
          Overview
        </NavLink>
        <NavLink to={`${base}/scans`}>Scans</NavLink>
        <NavLink to={`${base}/exceptions`}>Exceptions</NavLink>
        {maintain ? (
          <>
            <NavLink to={`${base}/jobs`}>Jobs</NavLink>
            <NavLink to={`${base}/schedules`}>Schedules</NavLink>
          </>
        ) : null}
        <NavLink to={`${base}/settings`}>Settings</NavLink>
      </nav>
      {current ? <Outlet context={context} /> : <Loading />}
    </div>
  );
}
