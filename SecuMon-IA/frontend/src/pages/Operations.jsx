import { useState } from "react";
import Icon from "../components/Icon.jsx";
import Dashboard from "./Dashboard.jsx";
import Incidents from "./Incidents.jsx";
import Audit from "./Audit.jsx";
import Integrations from "./Integrations.jsx";

const TABS = [["dashboard", "Tableau de bord"], ["incidents", "Incidents"], ["audit", "Piste d'audit"], ["integrations", "Intégrations"]];

function remembered() {
  try {
    const tab = sessionStorage.getItem("secubank.ops");
    return TABS.some(([id]) => id === tab) ? tab : "dashboard";
  } catch {
    return "dashboard";
  }
}

// Pilotage du SOC : une seule entree de navigation, quatre vues.
export default function Operations(props) {
  const { me } = props;
  const [tab, setTab] = useState(remembered);
  function choose(id) {
    setTab(id);
    try { sessionStorage.setItem("secubank.ops", id); } catch { /* onglet non memorise */ }
  }
  return (
    <div className="stack lg">
      <div className="page-head">
        <h1>Pilotage</h1>
        {me && <span className="small muted">{me.name}, {me.role_name}</span>}
      </div>
      {me && !me.can_write && (
        <div className="notice blue"><Icon name="eye" /><div><strong>Lecture seule</strong>
          <p>Le rôle auditeur consulte tout mais ne modifie rien. Chaque tentative est inscrite dans la piste d'audit.</p></div></div>
      )}
      <div className="tabs" role="group" aria-label="Vue">
        {TABS.map(([id, label]) => (
          <button key={id} aria-pressed={tab === id} onClick={() => choose(id)}>
            {label}{id === "incidents" && me?.open_incidents > 0 ? ` (${me.open_incidents})` : ""}
          </button>
        ))}
      </div>
      {tab === "incidents" ? <Incidents {...props} />
        : tab === "audit" ? <Audit {...props} />
        : tab === "integrations" ? <Integrations {...props} />
        : <Dashboard {...props} />}
    </div>
  );
}
