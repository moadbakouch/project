import { useEffect, useState } from "react";
import Icon from "../components/Icon.jsx";

const LAYERS = [
  ["Mutual TLS 1.3", "Only known terminals get in"],
  ["Sealed messages", "AES-CMAC checked in the HSM"],
  ["Anti-replay", "Each message counts once"],
  ["Tokenized cards", "No card number in any log"],
  ["Fraud AI", "LightGBM and Isolation Forest"],
  ["SOC and response agent", "Alerts, review, quarantine"],
];

export default function Login({ api, onSignIn, dark, toggleTheme }) {
  const [users, setUsers] = useState([]);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    api("/demo/users").then(setUsers).catch((e) => setError(e.message));
  }, [api]);

  async function submit(name, pass) {
    setBusy(true);
    setError(null);
    try {
      onSignIn(await api("/auth/login", { method: "POST", body: { username: name, password: pass } }));
    } catch (e) {
      setError(e.status === 429 ? `${e.message} (${e.data?.retry_after || 120} s)` : e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login">
      <section className="login-art">
        <div className="brand" style={{ padding: 0, color: "#fff" }}>
          <span className="brand-mark" style={{ background: "#fff", color: "#0a4334" }}><Icon name="shield" /></span>
          <span>SecuBank<small style={{ color: "#b9d8cb" }}>SecuMon-IA test bench</small></span>
        </div>
        <div className="stack lg">
          <h1>A bank built to be attacked.</h1>
          <p>
            Pay, transfer and manage a card like in a real banking app. Every payment crosses the real
            SecuMon-IA gateway, and the attack lab lets you try to break it.
          </p>
        </div>
        <ul className="layers">
          {LAYERS.map(([title, text]) => <li key={title}><b>{title}</b>{text}</li>)}
        </ul>
      </section>

      <section className="login-form">
        <div className="row between">
          <h2 style={{ fontFamily: "var(--display)", fontSize: 26 }}>Sign in</h2>
          <button className="btn sm ghost" onClick={toggleTheme} aria-label="Switch light or dark theme">
            <Icon name={dark ? "sun" : "moon"} />
          </button>
        </div>

        <div className="stack">
          <h3>Demo accounts (fictional people)</h3>
          {users.map((u) => (
            <button key={u.username} className="persona" disabled={busy}
                    onClick={() => submit(u.username, u.password)}>
              <span className={`avatar ${u.role === "analyst" ? "analyst" : ""}`}>
                {u.name.split(" ").map((p) => p[0]).join("")}
              </span>
              <span className="grow">
                <b>{u.name}</b>
                <span className="small muted" style={{ display: "block" }}>
                  {u.role === "analyst"
                    ? "SOC analyst: attack lab and security console"
                    : `Customer in ${u.city} · card PIN ${u.pin}`}
                </span>
              </span>
              <Icon name="play" size={16} />
            </button>
          ))}
        </div>

        <form className="stack" onSubmit={(e) => { e.preventDefault(); submit(username, password); }}>
          <h3>Or type the credentials</h3>
          <label className="field"><span>Username</span>
            <input className="input" value={username} autoComplete="username" autoCapitalize="none"
                   onChange={(e) => setUsername(e.target.value)} placeholder="amina" />
          </label>
          <label className="field"><span>Password</span>
            <input className="input" type="password" value={password} autoComplete="current-password"
                   onChange={(e) => setPassword(e.target.value)} placeholder="demo1234" />
          </label>
          {error && <p className="error-text" role="alert">{error}</p>}
          <button className="btn primary block" disabled={busy || !username || !password}>
            {busy ? <span className="spinner" /> : "Sign in"}
          </button>
          <p className="small muted">
            Customers use the password <span className="mono">demo1234</span>, the analyst uses <span className="mono">soc-demo</span>.
            Five wrong passwords lock an account for two minutes. Everything here is test data.
          </p>
        </form>
      </section>
    </div>
  );
}
