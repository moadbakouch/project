import { useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { PlasticCard } from "../components/Activity.jsx";

function Switch({ checked, onChange, label }) {
  return <button className="switch" role="switch" aria-checked={checked} aria-label={label} onClick={() => onChange(!checked)} />;
}

export default function Cards({ api, overview, refresh, notify }) {
  const card = overview.cards[0];
  const [limit, setLimit] = useState(String(card.daily_limit));
  const [pin, setPin] = useState({ current: "", next: "" });
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);

  async function call(path, options, done) {
    setError(null);
    try {
      await api(path, options);
      await refresh();
      if (done) notify(done);
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    }
  }
  const base = `/cards/${card.id}`;
  const frozen = card.status === "frozen";

  return (
    <>
      <div className="page-head"><h1>Card</h1></div>
      {error && <div className="notice red" style={{ marginBottom: 16 }}><Icon name="alert" /><div><strong>Request failed</strong><p>{error}</p></div></div>}
      <div className="cols">
        <div className="stack lg">
          <section>
            <div className="section-title">Security</div>
            <div className="list">
              <div className="list-row">
                <div className="grow"><div className="title">Freeze card</div>
                  <div className="sub">{frozen ? card.freeze_reason : "Blocks all payments until you unfreeze"}</div></div>
                <Switch checked={frozen} label="Freeze card"
                        onChange={(on) => call(`${base}/${on ? "freeze" : "unfreeze"}`, { method: "POST" }, on ? "Card frozen" : "Card unfrozen")} />
              </div>
              <div className="list-row">
                <div className="grow"><div className="title">Online payments</div><div className="sub">Purchases on websites and in apps</div></div>
                <Switch checked={card.online_enabled} label="Online payments"
                        onChange={(on) => call(`${base}/controls`, { method: "PATCH", body: { online_enabled: on } })} />
              </div>
              <div className="list-row">
                <div className="grow"><div className="title">Payments abroad</div><div className="sub">In-store payments outside Morocco</div></div>
                <Switch checked={card.abroad_enabled} label="Payments abroad"
                        onChange={(on) => call(`${base}/controls`, { method: "PATCH", body: { abroad_enabled: on } })} />
              </div>
            </div>
          </section>

          <section>
            <div className="section-title">Limits</div>
            <form className="panel pad row wrap" onSubmit={(e) => { e.preventDefault(); call(`${base}/controls`, { method: "PATCH", body: { daily_limit: Number(limit) } }, "Limit updated"); }}>
              <label className="field grow"><span>Daily limit (MAD)</span>
                <input className="input num" inputMode="numeric" value={limit} onChange={(e) => setLimit(e.target.value.replace(/[^0-9]/g, ""))} /></label>
              <button className="btn" style={{ alignSelf: "flex-end" }}>Save</button>
              <span className="hint" style={{ flexBasis: "100%" }}>Between 100 and 50,000 MAD. Contactless without PIN: {fmt(card.contactless_limit)} MAD per payment.</span>
            </form>
          </section>

          <section>
            <div className="section-title">PIN</div>
            {card.pin_locked ? (
              <form className="panel pad stack" onSubmit={async (e) => {
                e.preventDefault();
                if (await call(`${base}/unlock-pin`, { method: "POST", body: { password } }, "PIN unlocked")) setPassword("");
              }}>
                <div className="notice amber"><Icon name="lock" /><div><strong>PIN locked</strong><p>Three wrong entries. Enter your online banking password to unlock.</p></div></div>
                <label className="field"><span>Password</span>
                  <input className="input" type="password" value={password} autoComplete="current-password" onChange={(e) => setPassword(e.target.value)} /></label>
                <button className="btn primary" disabled={!password}>Unlock PIN</button>
              </form>
            ) : (
              <form className="panel pad stack" onSubmit={async (e) => {
                e.preventDefault();
                if (await call(`${base}/pin`, { method: "POST", body: { current: pin.current, new: pin.next } }, "PIN changed")) setPin({ current: "", next: "" });
              }}>
                <div className="row wrap">
                  <label className="field grow"><span>Current PIN</span>
                    <input className="input mono" type="password" inputMode="numeric" maxLength={6} value={pin.current} autoComplete="off"
                           onChange={(e) => setPin({ ...pin, current: e.target.value.replace(/\D/g, "") })} /></label>
                  <label className="field grow"><span>New PIN</span>
                    <input className="input mono" type="password" inputMode="numeric" maxLength={6} value={pin.next} autoComplete="off"
                           onChange={(e) => setPin({ ...pin, next: e.target.value.replace(/\D/g, "") })} /></label>
                </div>
                <span className="hint">{card.pin_tries_left} attempts remaining before the PIN locks.</span>
                <button className="btn" disabled={pin.current.length < 4 || pin.next.length < 4}>Change PIN</button>
              </form>
            )}
          </section>
        </div>

        <aside className="stack">
          <PlasticCard card={card} name={overview.user.name} />
          <div className="list">
            <div className="list-row"><span className="grow">Card number</span><span className="mono muted">{card.masked}</span></div>
            <div className="list-row"><span className="grow">Expires</span><span className="mono muted">{card.expiry}</span></div>
            <div className="list-row"><span className="grow">Type</span><span className="muted" style={{ textTransform: "capitalize" }}>{card.brand} {card.type}</span></div>
          </div>
          <p className="hint">SecuBank stores a token in place of the card number, and a verification value in place of the PIN.</p>
        </aside>
      </div>
    </>
  );
}
