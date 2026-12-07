import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, loadSession, makeApi, saveSession } from "./api.js";
import Icon, { Brand } from "./components/Icon.jsx";
import Login from "./pages/Login.jsx";
import Home from "./pages/Home.jsx";
import Pay from "./pages/Pay.jsx";
import Cards from "./pages/Cards.jsx";
import Transfer from "./pages/Transfer.jsx";
import Inbox from "./pages/Inbox.jsx";
import Security from "./pages/Security.jsx";
import Lab from "./pages/Lab.jsx";
import Soc from "./pages/Soc.jsx";
import SocAlerts from "./pages/SocAlerts.jsx";
import Reviews from "./pages/Reviews.jsx";
import System from "./pages/System.jsx";
import Operations from "./pages/Operations.jsx";
import Models from "./pages/Models.jsx";

const CUSTOMER_NAV = [
  { id: "home", label: "Comptes", short: "Accueil", icon: "home" },
  { id: "pay", label: "Payer", icon: "pay" },
  { id: "cards", label: "Carte", icon: "card" },
  { id: "transfer", label: "Virement", icon: "transfer" },
  { id: "inbox", label: "Notifications", icon: "bell" },
  { id: "security", label: "Sécurité", icon: "shield" },
];
// Sur telephone : cinq onglets, Payer au centre. Les notifications passent dans la barre du haut.
const CUSTOMER_TABS = ["home", "cards", "pay", "transfer", "security"];
const ANALYST_NAV = [
  { id: "lab", label: "Simulation d'attaques", short: "Attaques", icon: "flask" },
  { id: "soc", label: "Événements", short: "Journal", icon: "radar" },
  { id: "alerts", label: "Alertes", icon: "alert" },
  { id: "reviews", label: "Revue des dossiers", short: "Dossiers", icon: "inbox" },
  { id: "ops", label: "Pilotage", icon: "shield" },
  { id: "models", label: "Modèles", icon: "chip" },
  { id: "system", label: "Infrastructure", short: "Infra", icon: "server" },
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

function Shell({ nav, tabs, bell, route, go, badges, session, signOut, dark, toggleTheme, scope, console: dense, children }) {
  const [menu, setMenu] = useState(false);
  const initials = session.user.name.split(" ").map((p) => p[0]).join("").slice(0, 2);
  const role = session.user.role === "analyst" ? "Analyste sécurité" : "Compte personnel";
  const themeLabel = dark ? "Passer au thème clair" : "Passer au thème sombre";
  const tabItems = tabs ? tabs.map((id) => nav.find((item) => item.id === id)) : nav;
  useEffect(() => {
    if (!menu) return undefined;
    const onKey = (e) => e.key === "Escape" && setMenu(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [menu]);
  return (
    <div className={`shell ${dense ? "console" : ""}`}>
      <aside className="sidebar">
        <Brand />
        <div className="scope">{scope}</div>
        <nav aria-label="Navigation principale">
          {nav.map((item) => (
            <button key={item.id} className="nav-item" aria-current={route === item.id ? "page" : undefined}
                    onClick={() => go(item.id)}>
              <Icon name={item.icon} />{item.label}
              {badges[item.id] > 0 && <span className="count">{badges[item.id]}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="who">
            <span className="avatar round">{initials}</span>
            <div className="grow"><b>{session.user.name}</b><span className="small muted">{role}</span></div>
          </div>
          <button className="nav-item" onClick={toggleTheme}><Icon name={dark ? "sun" : "moon"} />{dark ? "Thème clair" : "Thème sombre"}</button>
          <button className="nav-item" onClick={signOut}><Icon name="out" />Se déconnecter</button>
        </div>
      </aside>
      <div>
        <header className="topbar">
          <Brand />
          <div className="row" style={{ gap: 0 }}>
            {bell && (
              <button className="icon-btn" onClick={() => go(bell)} aria-label={`Notifications${badges[bell] ? `, ${badges[bell]} non lues` : ""}`}>
                <Icon name="bell" size={23} />
                {badges[bell] > 0 && <span className="count">{badges[bell]}</span>}
              </button>
            )}
            <button className="me" onClick={() => setMenu(true)} aria-label="Mon compte" aria-haspopup="dialog">
              <span className="avatar round">{initials}</span>
            </button>
          </div>
        </header>
        <main className="main">{children}</main>
      </div>
      <nav className="tabbar" aria-label="Navigation principale">
        {tabItems.map((item) => (
          <button key={item.id} className="tab" aria-current={route === item.id ? "page" : undefined}
                  onClick={() => go(item.id)}>
            <Icon name={item.icon} />{item.short || item.label}
            {badges[item.id] > 0 && <span className="count">{badges[item.id]}</span>}
          </button>
        ))}
      </nav>
      {menu && (
        <div className="scrim" onClick={() => setMenu(false)}>
          <div className="sheet" role="dialog" aria-modal="true" aria-label="Mon compte" onClick={(e) => e.stopPropagation()}>
            <div className="who" style={{ padding: "0 0 12px" }}>
              <span className="avatar round">{initials}</span>
              <div className="grow"><b>{session.user.name}</b><span className="small muted">{role}</span></div>
            </div>
            <div className="list">
              <button className="list-row" onClick={toggleTheme}><Icon name={dark ? "sun" : "moon"} /><span className="grow">{themeLabel}</span></button>
              <button className="list-row bad-text" onClick={signOut}><Icon name="out" /><span className="grow">Se déconnecter</span></button>
            </div>
          </div>
        </div>
      )}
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
    <Shell nav={CUSTOMER_NAV} tabs={CUSTOMER_TABS} bell="inbox" route={route} go={go} badges={badges} scope="Banque en ligne" {...props}>
      {error && <div className="notice red" style={{ marginBottom: 16 }}><Icon name="alert" /><div><strong>Connexion au serveur perdue</strong><p>{error}</p></div></div>}
      {!overview ? <div className="row muted"><span className="spinner" />Chargement</div>
        : route === "pay" ? <Pay {...page} />
        : route === "cards" ? <Cards {...page} />
        : route === "transfer" ? <Transfer {...page} />
        : route === "inbox" ? <Inbox {...page} />
        : route === "security" ? <Security {...page} signOut={props.signOut} />
        : <Home {...page} />}
      {sms && (
        <aside className="sms" role="status">
          <div className="row between">
            <span className="small muted">Messages, maintenant</span>
            <button className="btn sm ghost" onClick={() => setSms(null)} aria-label="Fermer"><Icon name="x" /></button>
          </div>
          <b>SecuBank</b>
          <p className="small">{sms.body}</p>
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
  // Role fin de la console (analyste, responsable, auditeur) et incidents ouverts.
  const [me, setMe] = useState(null);
  const loadMe = useCallback(async () => {
    try { setMe(await api("/soc/me")); } catch { /* garde la valeur courante */ }
  }, [api]);
  usePoll(loadMe, 5000, [loadMe]);
  const badges = { alerts: overview?.open_alerts || 0, reviews: overview?.pending_reviews || 0, ops: me?.open_incidents || 0 };
  const page = { ...props, overview, refresh, go, me };
  return (
    <Shell nav={ANALYST_NAV} route={route} go={go} badges={badges} scope="Opérations de sécurité" console {...props}>
      {me && !me.can_write && route !== "ops" && (
        <div className="notice blue" style={{ marginBottom: 16 }}><Icon name="eye" /><div><strong>Lecture seule</strong>
          <p>Vous êtes connecté comme auditeur : les boutons qui modifient quelque chose seront refusés.</p></div></div>
      )}
      {route === "ops" ? <Operations {...page} />
        : route === "soc" ? <Soc {...page} />
        : route === "alerts" ? <SocAlerts {...page} />
        : route === "reviews" ? <Reviews {...page} />
        : route === "models" ? <Models {...page} />
        : route === "system" ? <System {...page} />
        : <Lab {...page} />}
    </Shell>
  );
}
