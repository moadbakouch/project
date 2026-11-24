import { useEffect, useState } from "react";
import Icon from "../components/Icon.jsx";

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
      <div className="login-box">
        <div className="row between">
          <div className="brand"><span className="brand-mark">S</span>SecuBank</div>
          <button className="btn sm ghost" onClick={toggleTheme} aria-label={dark ? "Use light theme" : "Use dark theme"}>
            <Icon name={dark ? "sun" : "moon"} />
          </button>
        </div>

        <form className="stack" onSubmit={(e) => { e.preventDefault(); submit(username, password); }}>
          <h1>Sign in</h1>
          <label className="field"><span>Username</span>
            <input className="input" value={username} autoComplete="username" autoCapitalize="none"
                   onChange={(e) => setUsername(e.target.value)} />
          </label>
          <label className="field"><span>Password</span>
            <input className="input" type="password" value={password} autoComplete="current-password"
                   onChange={(e) => setPassword(e.target.value)} />
          </label>
          {error && <p className="error-text" role="alert">{error}</p>}
          <button className="btn primary block" disabled={busy || !username || !password}>
            {busy ? <span className="spinner" /> : "Sign in"}
          </button>
        </form>

        <div className="or">Test accounts</div>
        <div className="list">
          {users.map((u) => (
            <button key={u.username} className="list-row" disabled={busy} onClick={() => submit(u.username, u.password)}>
              <span className="avatar">{u.name.split(" ").map((p) => p[0]).join("")}</span>
              <span className="grow">
                <span className="title" style={{ display: "block" }}>{u.name}</span>
                <span className="sub">
                  {u.role === "analyst" ? "Security analyst" : `Customer, ${u.city}. Card PIN ${u.pin}`}
                </span>
              </span>
              <span className="sub mono">{u.username}</span>
            </button>
          ))}
        </div>
        <p className="hint">
          Test environment for the SecuMon-IA platform. Fictional people and money. Passwords:
          {" "}<span className="mono">demo1234</span> for customers, <span className="mono">soc-demo</span> for the analyst.
        </p>
      </div>
    </div>
  );
}
