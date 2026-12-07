import { useEffect, useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { PlasticCard, ReviewPrompt, Transactions } from "../components/Activity.jsx";
import { download } from "../device.js";

export default function Home({ api, session, overview, notes, refresh, go, notify, setOverview }) {
  const main = overview.accounts.find((a) => a.kind === "current") || overview.accounts[0];
  const [accountId, setAccountId] = useState(main.id);
  const [lines, setLines] = useState(null);
  const account = overview.accounts.find((a) => a.id === accountId) || main;
  const card = overview.cards[0];
  const prompts = notes.filter((n) => n.needs_answer);

  useEffect(() => {
    let alive = true;
    api(`/accounts/${accountId}/statement?limit=25`).then((d) => alive && setLines(d)).catch(() => {});
    return () => { alive = false; };
    // Recharge quand le solde ou les notifications changent.
  }, [api, accountId, account.balance, notes.length]);

  function answered(result, mine, error) {
    if (error) return notify(error);
    setOverview(result.overview);
    notify(mine ? "Paiement confirmé" : "Carte bloquée, paiement remboursé");
    refresh();
  }

  const [whole, cents] = fmt(account.balance).split(",");
  const frozen = card.status === "frozen";

  return (
    <div className="cols">
      <div className="stack lg">
        <section className="hero">
          <h1 className="sr-only">Comptes</h1>
          {overview.accounts.length > 1 && (
            <div className="seg" role="group" aria-label="Compte">
              {overview.accounts.map((a) => (
                <button key={a.id} aria-pressed={a.id === accountId} onClick={() => { setLines(null); setAccountId(a.id); }}>
                  {a.label}
                </button>
              ))}
            </div>
          )}
          <div className="balance num">{whole}<small>,{cents} MAD</small></div>
          <div className="small muted mono">{account.iban}</div>
          <div className="hero-actions">
            <button className="btn primary" onClick={() => go("pay")}><Icon name="pay" />Payer</button>
            <button className="btn" onClick={() => go("transfer")}><Icon name="transfer" />Virement</button>
          </div>
        </section>

        {(prompts.length > 0 || frozen || card.pin_locked) && (
          <div className="stack">
            {prompts.map((note) => <ReviewPrompt key={note.id} note={note} api={api} onDone={answered} />)}
            {frozen && (
              <div className="notice red"><Icon name="snow" />
                <div className="grow"><strong>Carte bloquée</strong><p>{card.freeze_reason}.</p></div>
                <button className="btn sm" onClick={() => go("cards")}>Gérer</button>
              </div>
            )}
            {card.pin_locked && (
              <div className="notice amber"><Icon name="lock" />
                <div className="grow"><strong>Code PIN verrouillé</strong><p>Trois codes PIN erronés.</p></div>
                <button className="btn sm" onClick={() => go("cards")}>Déverrouiller</button>
              </div>
            )}
          </div>
        )}

        <button className="card-strip" onClick={() => go("cards")}>
          <span className={`plastic mini ${frozen ? "frozen" : ""}`} />
          <span className="grow">
            <b>Carte <span style={{ textTransform: "capitalize" }}>{card.brand}</span> <span className="num">•••• {card.last4}</span></b>
            <span className="sub" style={{ display: "block" }}>
              {frozen ? <span className="bad-text">Bloquée</span> : `Plafond ${fmt(card.daily_limit)} MAD par jour`}
            </span>
          </span>
          <Icon name="chevron" />
        </button>

        <section>
          <div className="section-head">
            <h2>Opérations</h2>
            <Export api={api} session={session} account={account} notify={notify} />
          </div>
          {!lines ? <div className="row muted" style={{ marginTop: 16 }}><span className="spinner" />Chargement</div>
            : lines.length === 0 ? <div className="empty">Aucune opération sur ce compte. Votre premier paiement apparaîtra ici.</div>
            : <Transactions lines={lines} />}
        </section>
      </div>

      <aside className="stack hide-sm">
        <PlasticCard card={card} name={overview.user.name} />
        <div className="list">
          <div className="list-row"><span className="grow">État</span>
            <span className={frozen ? "bad-text" : "ok-text"}>{frozen ? "Bloquée" : "Active"}</span></div>
          <div className="list-row"><span className="grow">Paiements en ligne</span><span className="muted">{card.online_enabled ? "Activés" : "Désactivés"}</span></div>
          <div className="list-row"><span className="grow">Paiements à l'étranger</span><span className="muted">{card.abroad_enabled ? "Activés" : "Désactivés"}</span></div>
          <div className="list-row"><span className="grow">Plafond journalier</span><span className="muted num">{fmt(card.daily_limit)} MAD</span></div>
        </div>
        <button className="btn" onClick={() => go("cards")}>Régler la carte</button>
      </aside>
    </div>
  );
}

// Releve mensuel : PDF ou CSV genere par la banque pour le compte affiche.
function Export({ api, session, account, notify }) {
  const [months, setMonths] = useState([]);
  const [month, setMonth] = useState("");
  useEffect(() => {
    api(`/accounts/${account.id}/months`).then((list) => { setMonths(list); setMonth(list[0] || ""); }).catch(() => {});
  }, [api, account.id]);
  if (!months.length) return null;
  const label = (m) => new Date(`${m}-01T00:00:00`).toLocaleDateString("fr-FR", { month: "long", year: "numeric" });
  const get = (kind) => download(
    `/accounts/${account.id}/${kind === "pdf" ? "statement.pdf" : "export.csv"}?month=${month}`,
    session.token, `releve-${account.id}-${month}.${kind}`).catch((e) => notify(e.message));
  return (
    <div className="export">
      <select className="input" value={month} onChange={(e) => setMonth(e.target.value)} aria-label="Mois du relevé">
        {months.map((m) => <option key={m} value={m}>{label(m)}</option>)}
      </select>
      <button className="btn sm" onClick={() => get("pdf")} aria-label="Télécharger le relevé en PDF">PDF</button>
      <button className="btn sm" onClick={() => get("csv")} aria-label="Télécharger le relevé en CSV">CSV</button>
    </div>
  );
}
