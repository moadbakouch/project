import { useEffect, useMemo, useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { Message, Pipeline } from "../components/Trace.jsx";

const GROUPS = [
  ["In store, Morocco", (m) => !m.online && m.country === "Morocco"],
  ["In store, abroad", (m) => !m.online && m.country !== "Morocco"],
  ["Online", (m) => m.online],
];

export function Receipt({ trace, merchant }) {
  const r = trace.result;
  const review = r.approved && r.decision === "REVIEW";
  const tone = !r.approved ? "red" : review ? "amber" : "green";
  return (
    <div className="panel receipt">
      <span className={`status-icon ${tone}`}><Icon name={r.approved ? "check" : "x"} /></span>
      <div className="grow">
        <div className="row between">
          <strong>{!r.approved ? "Declined" : review ? "Approved, confirmation requested" : "Approved"}</strong>
          <span className="amount">{fmt(r.amount)} MAD</span>
        </div>
        <div className="small muted">
          {merchant ? `${merchant} · ` : ""}{r.approved ? "Response code 00" : `${r.text} · response code ${r.code || "none"}`}
        </div>
        {r.reasons.length > 0 && <ul>{r.reasons.map((x) => <li key={x}>{x}</li>)}</ul>}
      </div>
    </div>
  );
}

export default function Pay({ api, overview, setOverview, refresh }) {
  const card = overview.cards[0];
  const [merchants, setMerchants] = useState([]);
  const [merchant, setMerchant] = useState(null);
  const [amount, setAmount] = useState("");
  const [method, setMethod] = useState("chip");
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [trace, setTrace] = useState(null);

  useEffect(() => { api("/merchants").then(setMerchants).catch((e) => setError(e.message)); }, [api]);
  const grouped = useMemo(() => GROUPS.map(([label, test]) => [label, merchants.filter(test)]), [merchants]);
  const value = Number(amount);
  const needsPin = merchant && !merchant.online && method === "chip";
  const ready = merchant && value > 0 && (!needsPin || pin.length >= 4);

  function choose(m) {
    setMerchant(m);
    setMethod(m.online ? "online" : "chip");
    setPin("");
    setTrace(null);
    setError(null);
  }

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const result = await api("/pay", { method: "POST", body: {
        card_id: card.id, merchant_id: merchant.id, amount: Math.round(value * 100) / 100,
        method: merchant.online ? "online" : method, pin: needsPin ? pin : null,
      } });
      setTrace(result.trace);
      setOverview(result.overview);
      setPin("");
      refresh();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  const press = (key) => setPin((p) => (key === "del" ? p.slice(0, -1) : p.length < 6 ? p + key : p));

  return (
    <>
      <div className="page-head"><h1>Pay</h1><span className="small muted">Card •••• {card.last4}</span></div>
      <div className="cols even">
        <div className="stack lg">
          {grouped.map(([label, list]) => list.length > 0 && (
            <section key={label}>
              <div className="section-title">{label}</div>
              <div className="list">
                {list.map((m) => (
                  <button key={m.id} className="list-row" aria-pressed={merchant?.id === m.id} onClick={() => choose(m)}>
                    <span className="avatar">{m.name[0]}</span>
                    <span className="grow">
                      <span className="title" style={{ display: "block" }}>{m.name}</span>
                      <span className="sub">{m.category}{m.city ? ` · ${m.city}` : ""}</span>
                    </span>
                    <span className="sub mono">{m.terminal}</span>
                  </button>
                ))}
              </div>
            </section>
          ))}
        </div>

        <div className="stack">
          {!merchant ? (
            <div className="panel"><div className="empty">Select a merchant</div></div>
          ) : (
            <section className="panel pad stack">
              <div>
                <h2>{merchant.name}</h2>
                <div className="small muted">{merchant.online ? "Online" : `${merchant.city}, ${merchant.country}`} · terminal {merchant.terminal}</div>
              </div>
              <label className="field"><span>Amount</span>
                <div className="row">
                  <input className="input amount num grow" inputMode="decimal" placeholder="0.00" value={amount}
                         onChange={(e) => setAmount(e.target.value.replace(",", ".").replace(/[^0-9.]/g, ""))} />
                  <span className="muted" style={{ fontWeight: 600 }}>MAD</span>
                </div>
              </label>

              {!merchant.online && (
                <div className="field"><span>Payment method</span>
                  <div className="choice" role="group">
                    <button aria-pressed={method === "chip"} onClick={() => setMethod("chip")}>Chip and PIN</button>
                    <button aria-pressed={method === "contactless"} onClick={() => { setMethod("contactless"); setPin(""); }}>Contactless</button>
                  </div>
                  {method === "contactless" && <span className="hint">No PIN up to {fmt(card.contactless_limit)} MAD.</span>}
                </div>
              )}

              {needsPin && (
                <div className="field"><span>PIN</span>
                  <div className="pin-dots" aria-label={`${pin.length} digits entered`}>
                    {[0, 1, 2, 3].map((i) => <i key={i} className={pin.length > i ? "on" : ""} />)}
                  </div>
                  <div className="pinpad">
                    {["1", "2", "3", "4", "5", "6", "7", "8", "9"].map((k) => <button key={k} onClick={() => press(k)}>{k}</button>)}
                    <span />
                    <button onClick={() => press("0")}>0</button>
                    <button onClick={() => press("del")} aria-label="Delete"><Icon name="arrowDown" style={{ transform: "rotate(90deg)" }} /></button>
                  </div>
                </div>
              )}

              {error && <p className="error-text" role="alert">{error}</p>}
              <button className="btn primary block" disabled={!ready || busy} onClick={submit}>
                {busy ? <span className="spinner" /> : value > 0 ? `Pay ${fmt(value)} MAD` : "Pay"}
              </button>
            </section>
          )}

          {trace && (
            <>
              <Receipt trace={trace} merchant={merchant?.name} />
              <Pipeline trace={trace} />
              <Message trace={trace} />
            </>
          )}
        </div>
      </div>
    </>
  );
}
