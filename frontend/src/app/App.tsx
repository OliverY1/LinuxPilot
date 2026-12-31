import { useEffect, useRef, useState, lazy, Suspense } from "react";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  BrowserRouter,
  Routes,
  Route,
  useLocation,
  Link,
} from "react-router-dom";
import {
  Menu,
  Moon,
  Sun,
  RefreshCw,
  LogOut,
  ChevronDown,
  UserRound,
} from "lucide-react";
import { api, ApiError, setCsrf } from "../services/api";
import type { Auth, AuthStatus } from "../types/api";
import { AuthPage } from "../features/auth";
import { Overview } from "../features/overview";
const Monitoring = lazy(() =>
  import("../features/monitoring").then((m) => ({ default: m.Monitoring })),
);
const Terminal = lazy(() =>
  import("../features/terminal").then((m) => ({ default: m.Terminal })),
);
import { Processes, Users, Groups, Services } from "../features/administration";
import { Files } from "../features/files";
import { Docker } from "../features/docker";
import { Firewall } from "../features/firewall";
import { Network } from "../features/network";
import { Packages } from "../features/packages";
import { Scheduler } from "../features/scheduler";
import { Ssh } from "../features/ssh";
import { Storage } from "../features/storage";
import { LogViewer } from "../features/inventory";
import { Settings, Security } from "../features/settings";
import { Loading, Failure } from "../components/common";
import { Button } from "../components/ui/button";
import { SessionContext } from "./context";
import { ActionsProvider } from "../components/dialog";
import { Sidebar, groups } from "./navigation";
import { AccessSwitch } from "./access";
import { useLiveMetrics } from "../hooks/metrics";
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (count, error) =>
        !(
          error instanceof ApiError && [401, 403, 501].includes(error.status)
        ) && count < 1,
      staleTime: 3000,
      refetchOnWindowFocus: false,
    },
  },
});
function Session() {
  const [generation, setGeneration] = useState(0),
    client = useQueryClient();
  const me = useQuery({
    queryKey: ["me", generation],
    queryFn: async () => {
      const data = await api<Auth>("/auth/me");
      if (data.csrf) setCsrf(data.csrf);
      return data;
    },
    retry: false,
  });
  const signedOut = me.error instanceof ApiError && me.error.status === 401;
  const status = useQuery({
    queryKey: ["auth-status", generation],
    queryFn: () => api<AuthStatus>("/auth/status"),
    enabled: signedOut,
    retry: false,
  });
  useEffect(() => {
    if (me.data?.csrf) {
      setCsrf(me.data.csrf);
    }
  }, [me.data?.csrf]);
  function refresh() {
    setCsrf("");
    client.clear();
    setGeneration((g) => g + 1);
  }
  if (me.isPending) return <Loading />;
  if (me.error && !signedOut)
    return <Failure error={me.error} retry={() => void me.refetch()} />;
  if (!me.data)
    return (
      <AuthPage
        helperAvailable={status.data?.helper_available ?? true}
        adminGroup={status.data?.admin_group ?? "sudo"}
        onSuccess={refresh}
      />
    );
  return (
    <SessionContext.Provider value={{ auth: me.data, refresh }}>
      <ActionsProvider>
        <Layout auth={me.data} refresh={refresh} />
      </ActionsProvider>
    </SessionContext.Provider>
  );
}
function Layout({ auth, refresh }: { auth: Auth; refresh: () => void }) {
  const [mobile, setMobile] = useState(false),
    [theme, setTheme] = useState(
      () => localStorage.getItem("linuxpilot-theme") ?? "dark",
    ),
    [logoutError, setLogoutError] = useState<Error | null>(null);
  const userMenuRef = useRef<HTMLDetailsElement>(null);
  const location = useLocation(),
    client = useQueryClient(),
    metrics = useLiveMetrics();
  useEffect(() => {
    function handleOutsideClick(e: MouseEvent) {
      const el = userMenuRef.current;
      if (el?.open && !el.contains(e.target as Node)) {
        el.open = false;
      }
    }
    function handleEscape(e: KeyboardEvent) {
      const el = userMenuRef.current;
      if (e.key === "Escape" && el?.open) {
        el.open = false;
      }
    }
    document.addEventListener("mousedown", handleOutsideClick);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handleOutsideClick);
      document.removeEventListener("keydown", handleEscape);
    };
  }, []);
  const item = groups
    .flatMap((g) => g.items)
    .find((i) => i.path === location.pathname);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("linuxpilot-theme", theme);
  }, [theme]);
  useEffect(() => {
    const host = metrics.data?.hostname;
    document.title = `${item?.label ?? "Not found"}${host ? ` · ${host}` : ""} · LinuxPilot`;
  }, [item?.label, metrics.data?.hostname]);
  async function logout() {
    try {
      await api("/auth/logout", { method: "POST" });
      refresh();
    } catch (e) {
      setLogoutError(e as Error);
    }
  }
  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobile ? "mobile-open" : ""}`}>
        <Sidebar close={() => setMobile(false)} />
      </aside>
      {mobile && (
        <button
          aria-label="Close navigation"
          className="sidebar-scrim"
          onClick={() => setMobile(false)}
        />
      )}
      <div className="workspace">
        <header className="topbar">
          <div className="topbar-left">
            <Button
              className="mobile-toggle"
              aria-label="Open navigation"
              variant="ghost"
              size="sm"
              onClick={() => setMobile(true)}
            >
              <Menu size={20} />
            </Button>
            <span className="topbar-host">
              <strong>{metrics.data?.hostname ?? "…"}</strong>
              {metrics.data && <span>{metrics.data.os}</span>}
            </span>
          </div>
          <div className="topbar-right">
            <span className="connection">
              <span className={`status-dot ${metrics.live ? "" : "offline"}`} />
              {metrics.live ? "Live connection" : "Polling"}
            </span>
            <Button
              aria-label="Refresh server data"
              title="Refresh server data"
              variant="ghost"
              size="sm"
              onClick={() => void client.invalidateQueries()}
            >
              <RefreshCw size={16} />
            </Button>
            <Button
              aria-label="Toggle color theme"
              title="Toggle color theme"
              variant="ghost"
              size="sm"
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
            >
              {theme === "dark" ? <Sun size={17} /> : <Moon size={17} />}
            </Button>
            <AccessSwitch />
            <details ref={userMenuRef} className="user-menu">
              <summary aria-label={`Account ${auth.username}`}>
                <UserRound size={16} />
                <span>{auth.username}</span>
                <ChevronDown size={14} />
              </summary>
              <div className="user-dropdown">
                <p>Linux account, UID {auth.uid}</p>
                <Button variant="ghost" onClick={() => void logout()}>
                  <LogOut size={15} />
                  Sign out
                </Button>
              </div>
            </details>
          </div>
        </header>
        <main>
          <div className="page-heading">
            <h1>{item?.label ?? "Page not found"}</h1>
            <p>{item?.description ?? "This location does not exist."}</p>
          </div>
          {logoutError && <Failure error={logoutError} />}
          <Suspense fallback={<Loading />}>
            <Routes>
              <Route
                path="/"
                element={
                  metrics.error ? (
                    <Failure error={metrics.error} />
                  ) : (
                    <Overview metrics={metrics.data} />
                  )
                }
              />
              <Route
                path="/monitoring"
                element={
                  metrics.error ? (
                    <Failure error={metrics.error} />
                  ) : (
                    <Monitoring metrics={metrics.data} />
                  )
                }
              />
              <Route path="/processes" element={<Processes />} />
              <Route path="/users" element={<Users />} />
              <Route path="/groups" element={<Groups />} />
              <Route
                path="/permissions"
                element={<Files key="permissions" permissions />}
              />
              <Route path="/files" element={<Files key="files" />} />
              <Route path="/services" element={<Services />} />
              <Route path="/logs" element={<LogViewer />} />
              <Route path="/packages" element={<Packages />} />
              <Route path="/firewall" element={<Firewall />} />
              <Route path="/ssh" element={<Ssh />} />
              <Route path="/docker" element={<Docker />} />
              <Route path="/scheduler" element={<Scheduler />} />
              <Route path="/network" element={<Network />} />
              <Route path="/storage" element={<Storage />} />
              <Route path="/terminal" element={<Terminal />} />
              <Route path="/security" element={<Security />} />
              <Route path="/settings" element={<Settings />} />
              <Route
                path="*"
                element={<Link to="/">Return to overview</Link>}
              />
            </Routes>
          </Suspense>
        </main>
      </div>
    </div>
  );
}
export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Session />
      </BrowserRouter>
    </QueryClientProvider>
  );
}
