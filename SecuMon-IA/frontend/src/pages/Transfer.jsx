import { useEffect, useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";

export default function Transfer({ api, overview, setOverview, refresh, notify }) {
  const [targets, setTargets] = useState([]);
  const [source, setSource] = useState(overview.accounts[0].id);
  const [target, setTarget] = useState("");
  const [amount, setAmount] = useState("");
  const [label, setLabel] = useState("");
  const [challenge, setChallenge] = useState(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [done, setDone] = useState(null);

  useEffect(() => { api("/beneficiaries").then(setTargets).catch((e) => setError(e.message)); }, [api]);
  const options = targets.filter((t) => t.id !== source);
  const chosen = options.find((t) => t.id === target);
  const value = Number(amount);
  const needsCode = chosen && !chosen.own && value >= overview.otp_threshold;

  async function run(path, body) {
    setBusy(true);
    setError(null);
    try {
      const result = await api(path, { method: "POST", body });
      setOverview(result.overview);
      if (result.status === "otp_required") {
        setChallenge(result.challenge);
        refresh();
      } else {
        setDone({ amount: value, to: chosen.own ? chosen.label : chosen.name });
        setChallenge(null);
        setCode("");
        setAmount("");
        setLabel("");
        notify("Transfer sent");
      }
    } catch (e) {
      setError(e.message);
      if (["cancelled", "expired"].includes(e.data?.code)) { setChallenge(null); setCode(""); }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack lg">
      <div className="page-head">
        <div><h1>Send money</h1>
          <p>Transfers of {fmt(overview.otp_threshold)} MAD or more to someone else need a one-time code,
            tied to that exact amount and recipient.</p></div>
      </div>

      <div className="cols even">
        <section className="card stack">
          {done && <div className="banner ok"><Icon name="check" /><div><strong>Transfer sent</strong><p>{fmt(done.amount)} MAD to {done.to}.</p></div></div>}
          {!challenge ? (
            <form className="stack" onSubmit={(e) => { e.preventDefault(); setDone(null); run("/transfers", { source, target, amount: Math.round(value * 100) / 100, label }); }}>
              <label className="field"><span>From</span>
                <select className="input" value={source} onChange={(e) => { setSource(e.target.value); setTarget(""); }}>
                  {overview.accounts.map((a) => <option key={a.id} value={a.id}>{a.label} · {fmt(a.balance)} MAD</option>)}
                </select></label>
              <label className="field"><span>To</span>
                <select className="input" value={target} onChange={(e) => setTarget(e.target.value)}>
                  <option value="">Choose a recipient</option>
                  {options.map((t) => <option key={t.id} value={t.id}>{t.own ? `My ${t.label.toLowerCase()}` : `${t.name} · ${t.iban}`}</option>)}
                </select></label>
              <label className="field"><span>Amount (MAD)</span>
                <input className="input big num" inputMode="decimal" placeholder="0.00" value={amount}
                       onChange={(e) => setAmount(e.target.value.replace(",", ".").replace(/[^0-9.]/g, ""))} /></label>
              <label className="field"><span>Message (optional)</span>
                <input className="input" maxLength={60} value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Rent, gift..." /></label>
              {needsCode && <div className="banner info"><Icon name="lock" /><div><strong>A confirmation code will be required</strong>
                <p>We send a 6-digit code to your phone (shown on screen in this demo).</p></div></div>}
              {error && <p className="error-text" role="alert">{error}</p>}
              <button className="btn primary block" disabled={busy || !target || !(value > 0)}>
                {busy ? <span className="spinner" /> : needsCode ? "Continue" : "Send"}
              </button>
            </form>
          ) : (
            <form className="stack" onSubmit={(e) => { e.preventDefault(); run("/transfers/confirm", { challenge, code }); }}>
              <h2>Enter the confirmation code</h2>
              <p className="muted">Sending <b>{fmt(value)} MAD</b> to <b>{chosen?.name}</b>. The code is valid for 2 minutes
                and 3 tries, and only for this transfer.</p>
              <input className="input big mono" inputMode="numeric" maxLength={6} placeholder="000000" value={code} autoFocus
                     style={{ textAlign: "center", letterSpacing: "0.3em" }} autoComplete="one-time-code"
                     onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
              {error && <p className="error-text" role="alert">{error}</p>}
              <div className="row">
                <button type="button" className="btn grow" onClick={() => { setChallenge(null); setCode(""); setError(null); }}>Cancel</button>
                <button className="btn primary grow" disabled={busy || code.length !== 6}>{busy ? <span className="spinner" /> : "Confirm transfer"}</button>
              </div>
            </form>
          )}
        </section>

        <aside className="card flat stack">
          <h3>Why a code?</h3>
          <p className="small">If someone steals your password, they still cannot move your money: they also need
            the phone that receives the code. This is called two-factor authentication.</p>
          <p className="small">The code only works for the amount and recipient shown, so a thief cannot
            reuse it to send money elsewhere. Three wrong codes cancel the transfer and warn the security team.</p>
          <hr className="divider" />
          <h3>Your accounts</h3>
          {overview.accounts.map((a) => (
            <div className="row between" key={a.id}><span>{a.label}</span><b className="num">{fmt(a.balance)} MAD</b></div>
          ))}
        </aside>
      </div>
    </div>
  );
}
