import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, loadSession, makeApi, saveSession } from "./api.js";
import Icon from "./components/Icon.jsx";
import Login from "./pages/Login.jsx";
import Home from "./pages/Home.jsx";
import Pay from "./pages/Pay.jsx";
import Cards from "./pages/Cards.jsx";
import Transfer from "./pages/Transfer.jsx";
import Inbox from "./pages/Inbox.jsx";
import Lab from "./pages/Lab.jsx";
import Soc from "./pages/Soc.jsx";
import SocAlerts from "./pages/SocAlerts.jsx";
import Reviews from "./pages/Reviews.jsx";
import System from "./pages/System.jsx";

const CUSTOMER_NAV = [
  { id: "home", label: "Home", icon: "home" },
  { id: "pay", label: "Pay", icon: "pay" },
  { id: "cards", label: "Cards", icon: "card" },
  { id: "transfer", label: "Transfer", icon: "transfer" },
  { id: "inbox", label: "Alerts", icon: "bell" },
];
const ANALYST_NAV = [
  { id: "lab", label: "Attack lab", short: "Lab", icon: "flask" },
  { id: "soc", label: "Live monitor", short: "Monitor", icon: "radar" },
  { id: "alerts", label: "Alerts", icon: "alert" },
  { id: "reviews", label: "Review queue", short: "Reviews", icon: "inbox" },
  { id: "system", label: "System", icon: "server" },
];

function useTheme() {
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem("secubank.theme") || "auto";
    } catch {
      return "auto";
    }
  });
  useEffect(() => {
    if (theme === "auto") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("secubank.theme", theme);
    } catch {
      /* preference non memorisee */
    }
  }, [theme]);
  const dark = theme === "dark" || (theme === "auto" && window.matchMedia?.("(prefers-color-scheme: dark)").matches);
  return [dark, () => setTheme(dark ? "light" : "dark")];
}

function useRoute(fallback) {
  const read = () => window.location.hash.replace(/^#\/?/, "") || fallback;
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const onHash = () => setRoute(read());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const go = useCallback((id) => {
    window.location.hash = `/${id}`;
    window.scrollTo(0, 0);
  }, []);
  return [route, go];
}

export default function App() {
  const [session, setSession] = useState(loadSession);
  const tokenRef = useRef(session?.token);
  tokenRef.current = session?.token;
  const [dark, toggleTheme] = useTheme();
  const [toast, setToast] = useState(null);

  const signOut = useCallback(() => {
    saveSession(null);
    setSession(null);
    window.location.hash = "";
  }, []);
  const api = useMemo(() => makeApi(() => tokenRef.current, signOut), [signOut]);
  const signIn = useCallback((next) => {
    saveSession(next);
    setSession(next);
    window.location.hash = "";
  }, []);
  const notify = useCallback((text) => {
    setToast(text);
    window.clearTimeout(notify.timer);
    notify.timer = window.setTimeout(() => setToast(null), 3200);
  }, []);

  if (!session) return <Login api={api} onSignIn={signIn} dark={dark} toggleTheme={toggleTheme} />;
  const shared = { api, session, signOut, notify, dark, toggleTheme };
  return (
    <>
      {session.user.role === "analyst" ? <AnalystApp {...shared} /> : <CustomerApp {...shared} />}
      {toast && <div className="toast" role="status">{toast}</div>}
    </>
  );
}

function Shell({ nav, route, go, badges, session, signOut, dark, toggleTheme, subtitle, wide, children }) {
  const initials = session.user.name.split(" ").map((p) => p[0]).join("").slice(0, 2);
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark"><Icon name="shield" /></span>
          <span>SecuBank<small>{subtitle}</small></span>
        </div>
        <nav className="stack" style={{ gap: 2 }} aria-label="Main">
          {nav.map((item) => (
            <button key={item.id} className="nav-item" aria-current={route === item.id ? "page" : undefined}
                    onClick={() => go(item.id)}>
              <Icon name={item.icon} />{item.label}
              {badges[item.id] > 0 && <span className="badge">{badges[item.id]}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="row">
            <span className={`avatar ${session.user.role === "analyst" ? "analyst" : ""}`}>{initials}</span>
            <div className="grow">
              <div style={{ fontWeight: 650 }}>{session.user.name}</div>
              <div className="small muted">{session.user.role === "analyst" ? "SOC analyst" : "Customer"}</div>
            </div>
          </div>
          <div className="row">
            <button className="btn sm ghost grow" onClick={signOut}><Icon name="out" />Sign out</button>
            <button className="btn sm ghost" onClick={toggleTheme} aria-label="Switch light or dark theme">
              <Icon name={dark ? "sun" : "moon"} />
            </button>
          </div>
        </div>
      </aside>
      <div>
        <header className="topbar">
          <div className="brand">
            <span className="brand-mark"><Icon name="shield" size={18} /></span>SecuBank
          </div>
          <div className="row" style={{ gap: 4 }}>
            <button className="btn sm ghost" onClick={toggleTheme} aria-label="Switch light or dark theme">
              <Icon name={dark ? "sun" : "moon"} />
            </button>
            <button className="btn sm ghost" onClick={signOut} aria-label="Sign out"><Icon name="out" /></button>
          </div>
        </header>
        <main className={`main ${wide ? "wide" : ""}`}>{children}</main>
      </div>
      <nav className="tabbar" aria-label="Main">
        {nav.map((item) => (
          <button key={item.id} className="tab" aria-current={route === item.id ? "page" : undefined}
                  onClick={() => go(item.id)}>
            <Icon name={item.icon} />{item.short || item.label}
            {badges[item.id] > 0 && <span className="badge">{badges[item.id]}</span>}
          </button>
        ))}
      </nav>
    </div>
  );
}

// Interroge le serveur a intervalle regulier ; s'arrete quand l'onglet est cache.
export function usePoll(fn, ms, deps = []) {
  const saved = useRef(fn);
  saved.current = fn;
  useEffect(() => {
    let alive = true;
    const tick = () => {
      if (alive && !document.hidden) saved.current();
    };
    tick();
    const id = window.setInterval(tick, ms);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
}

function CustomerApp(props) {
  const { api, session, notify } = props;
  const [route, go] = useRoute("home");
  const [overview, setOverview] = useState(null);
  const [notes, setNotes] = useState([]);
  const [error, setError] = useState(null);
  const seen = useRef(null);
  const [sms, setSms] = useState(null);

  const refresh = useCallback(async () => {
    try {
      const [o, n] = await Promise.all([api("/overview"), api("/notifications")]);
      setOverview(o);
      setNotes(n);
      setError(null);
      // Nouvelles notifications depuis le dernier passage : bandeau + faux SMS pour les codes.
      const ids = new Set(n.map((x) => x.id));
      if (seen.current) {
        const fresh = n.filter((x) => !seen.current.has(x.id));
        const otp = fresh.find((x) => x.kind === "otp");
        if (otp) setSms(otp);
        const other = fresh.find((x) => x.kind !== "otp");
        if (other) notify(other.title);
      }
      seen.current = ids;
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 401) setError(e.message);
    }
  }, [api, notify]);
  usePoll(refresh, 4000, [refresh]);
  useEffect(() => {
    if (!sms) return undefined;
    const id = window.setTimeout(() => setSms(null), 25000);
    return () => window.clearTimeout(id);
  }, [sms]);

  const badges = { inbox: overview?.unread || 0, home: overview?.to_confirm || 0 };
  const page = { api, session, overview, notes, refresh, go, notify, setOverview };
  return (
    <Shell nav={CUSTOMER_NAV} route={route} go={go} badges={badges} subtitle="Online banking" {...props}>
      {error && <div className="banner danger" style={{ marginBottom: 16 }}><Icon name="alert" /><div><strong>Connection problem</strong><p>{error}</p></div></div>}
      {!overview ? <div className="row muted"><span className="spinner" />Loading your accounts</div>
        : route === "pay" ? <Pay {...page} />
        : route === "cards" ? <Cards {...page} />
        : route === "transfer" ? <Transfer {...page} />
        : route === "inbox" ? <Inbox {...page} />
        : <Home {...page} />}
      {sms && (
        <aside className="sms" role="status">
          <div className="row between">
            <h3>Text message (simulated phone)</h3>
            <button className="btn sm ghost" onClick={() => setSms(null)} aria-label="Close"><Icon name="x" /></button>
          </div>
          <code>{sms.code}</code>
          <p className="small muted">{sms.body}</p>
        </aside>
      )}
    </Shell>
  );
}

function AnalystApp(props) {
  const { api } = props;
  const [route, go] = useRoute("lab");
  const [overview, setOverview] = useState(null);
  const refresh = useCallback(async () => {
    try {
      setOverview(await api("/soc/overview"));
    } catch {
      /* affiche par les pages */
    }
  }, [api]);
  usePoll(refresh, 2500, [refresh]);
  const badges = { alerts: overview?.open_alerts || 0, reviews: overview?.pending_reviews || 0 };
  const page = { ...props, overview, refresh, go };
  return (
    <Shell nav={ANALYST_NAV} route={route} go={go} badges={badges} subtitle="Security console" wide {...props}>
      {route === "soc" ? <Soc {...page} />
        : route === "alerts" ? <SocAlerts {...page} />
        : route === "reviews" ? <Reviews {...page} />
        : route === "system" ? <System {...page} />
        : <Lab {...page} />}
    </Shell>
  );
}
