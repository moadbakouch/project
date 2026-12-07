import { useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { PlasticCard } from "../components/Activity.jsx";
import { CardRules, TravelNotices, VirtualCards } from "../components/CardExtras.jsx";
import { CARD_TYPES } from "../labels.js";

function Switch({ checked, onChange, label }) {
  return <button className="switch" role="switch" aria-checked={checked} aria-label={label} onClick={() => onChange(!checked)} />;
}

export default function Cards({ api, overview, refresh, notify, go }) {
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
      <div className="page-head"><h1>Carte</h1></div>
      {error && <div className="notice red" style={{ marginBottom: 16 }}><Icon name="alert" /><div><strong>La demande a échoué</strong><p>{error}</p></div></div>}
      <div className="cols">
        <div className="stack lg">
          <section>
            <div className="section-title">Sécurité</div>
            <div className="list">
              <div className="list-row">
                <div className="grow"><div className="title">Bloquer la carte</div>
                  <div className="sub">{frozen ? card.freeze_reason : "Bloque tous les paiements jusqu'au déblocage"}</div></div>
                <Switch checked={frozen} label="Bloquer la carte"
                        onChange={(on) => call(`${base}/${on ? "freeze" : "unfreeze"}`, { method: "POST" }, on ? "Carte bloquée" : "Carte débloquée")} />
              </div>
              <div className="list-row">
                <div className="grow"><div className="title">Paiements en ligne</div><div className="sub">Achats sur les sites web et dans les applications</div></div>
                <Switch checked={card.online_enabled} label="Paiements en ligne"
                        onChange={(on) => call(`${base}/controls`, { method: "PATCH", body: { online_enabled: on } })} />
              </div>
              <div className="list-row">
                <div className="grow"><div className="title">Paiements à l'étranger</div><div className="sub">Paiements en magasin hors du Maroc</div></div>
                <Switch checked={card.abroad_enabled} label="Paiements à l'étranger"
                        onChange={(on) => call(`${base}/controls`, { method: "PATCH", body: { abroad_enabled: on } })} />
              </div>
            </div>
          </section>

          <section>
            <div className="section-title">Plafonds</div>
            <form className="panel pad row wrap" onSubmit={(e) => { e.preventDefault(); call(`${base}/controls`, { method: "PATCH", body: { daily_limit: Number(limit) } }, "Plafond mis à jour"); }}>
              <label className="field grow"><span>Plafond journalier (MAD)</span>
                <input className="input num" inputMode="numeric" value={limit} onChange={(e) => setLimit(e.target.value.replace(/[^0-9]/g, ""))} /></label>
              <button className="btn" style={{ alignSelf: "flex-end" }}>Enregistrer</button>
              <span className="hint" style={{ flexBasis: "100%" }}>Entre 100 et 50 000 MAD. Sans contact sans code PIN : {fmt(card.contactless_limit)} MAD par paiement.</span>
            </form>
          </section>

          <section>
            <div className="section-title">Code PIN</div>
            {card.pin_locked ? (
              <form className="panel pad stack" onSubmit={async (e) => {
                e.preventDefault();
                if (await call(`${base}/unlock-pin`, { method: "POST", body: { password } }, "Code PIN déverrouillé")) setPassword("");
              }}>
                <div className="notice amber"><Icon name="lock" /><div><strong>Code PIN verrouillé</strong><p>Trois saisies erronées. Entrez votre mot de passe de banque en ligne pour le déverrouiller.</p></div></div>
                <label className="field"><span>Mot de passe</span>
                  <input className="input" type="password" value={password} autoComplete="current-password" onChange={(e) => setPassword(e.target.value)} /></label>
                <button className="btn primary" disabled={!password}>Déverrouiller le code PIN</button>
              </form>
            ) : (
              <form className="panel pad stack" onSubmit={async (e) => {
                e.preventDefault();
                if (await call(`${base}/pin`, { method: "POST", body: { current: pin.current, new: pin.next } }, "Code PIN modifié")) setPin({ current: "", next: "" });
              }}>
                <div className="row wrap">
                  <label className="field grow"><span>Code PIN actuel</span>
                    <input className="input mono" type="password" inputMode="numeric" maxLength={6} value={pin.current} autoComplete="off"
                           onChange={(e) => setPin({ ...pin, current: e.target.value.replace(/\D/g, "") })} /></label>
                  <label className="field grow"><span>Nouveau code PIN</span>
                    <input className="input mono" type="password" inputMode="numeric" maxLength={6} value={pin.next} autoComplete="off"
                           onChange={(e) => setPin({ ...pin, next: e.target.value.replace(/\D/g, "") })} /></label>
                </div>
                <span className="hint">Encore {card.pin_tries_left} essais avant le verrouillage du code PIN.</span>
                <button className="btn" disabled={pin.current.length < 4 || pin.next.length < 4}>Changer le code PIN</button>
              </form>
            )}
          </section>

          <VirtualCards api={api} card={card} notify={notify} />
          <CardRules api={api} card={card} notify={notify} />
          <TravelNotices api={api} card={card} notify={notify} />
        </div>

        <aside className="stack">
          <PlasticCard card={card} name={overview.user.name} />
          <div className="list">
            <div className="list-row"><span className="grow">Numéro de carte</span><span className="mono muted">{card.masked}</span></div>
            <div className="list-row"><span className="grow">Expire fin</span><span className="mono muted">{card.expiry}</span></div>
            <div className="list-row"><span className="grow">Type</span><span className="muted" style={{ textTransform: "capitalize" }}>{card.brand} {CARD_TYPES[card.type] || card.type}</span></div>
          </div>
          <p className="hint">SecuBank conserve un jeton à la place du numéro de carte, et une valeur de vérification à la place du code PIN.</p>
        </aside>
      </div>
    </>
  );
}
