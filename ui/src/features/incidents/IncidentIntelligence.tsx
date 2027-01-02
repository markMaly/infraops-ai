import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { request } from "../../api/client";

type Investigation = {
  investigation_id?: string;
  what_happened?: string;
  why?: string;
  affected?: string[];
  recommended_next_step?: string;
  safe_to_resolve?: boolean;
  lifecycle?: string;
  autonomy_mode?: string;
  execution_authorized?: boolean;
  candidates?: Array<{ root_cause?: string; claim_kind?: string; confidence?: { assessment?: string; sample_size?: number } }>;
  evidence?: Array<{ id?: string; detail?: string }>;
  jira?: Array<{ key?: string; summary?: string; url?: string }>;
  plan?: { actions?: Array<{ action?: string; reasoning?: string }>; restart_healthy_dependents?: boolean };
  correlation?: { clusters?: Array<{ root_incident_id?: string; member_ids?: string[] }> };
  stability_windows_seconds?: { m5?: number; m30?: number };
};

export function IncidentIntelligence() {
  const [feedback, setFeedback] = useState("");
  const data = useQuery({
    queryKey: ["incident-intelligence"],
    queryFn: () => request<Investigation>("/operations-workspace/intelligence?environment=default"),
  });
  const row = data.data;
  if (data.isLoading) return <div className="skeleton" />;
  if (data.isError || !row) return <p>Vyšetrovanie incidentu nie je dostupné.</p>;
  return (
    <section>
      <header className="page-head">
        <div>
          <h1>Incidentová inteligencia</h1>
          <p className="lede">Čo sa stalo, prečo, čo je zasiahnuté a či je obnova bezpečná.</p>
        </div>
      </header>
      <div className="status-strip">
        <article className="card"><p className="muted">Čo sa stalo?</p><h2>{row.what_happened}</h2></article>
        <article className="card"><p className="muted">Prečo?</p><h2>{row.why}</h2></article>
        <article className="card"><p className="muted">Čo je zasiahnuté?</p><h2>{(row.affected || []).join(", ") || "Neznáme"}</h2></article>
      </div>
      <article className="card">
        <h2>Ďalší krok</h2>
        <p>{row.recommended_next_step}</p>
        <p>{row.safe_to_resolve ? "JARVIS môže navrhnúť obnovu." : "JARVIS teraz bezpečne neobnoví službu."}</p>
        <p className="muted">Režim {row.autonomy_mode}. Vykonanie ostáva vypnuté, kým politika a schválenie nepovolia akciu.</p>
        <p className="muted">Stabilita {row.stability_windows_seconds?.m5}s / {row.stability_windows_seconds?.m30}s. Stav {row.lifecycle}.</p>
      </article>
      <article className="card">
        <h2>Pravdepodobná príčina</h2>
        {(row.candidates || []).map((item) => (
          <p key={item.root_cause}>{item.root_cause} · {item.claim_kind} · {item.confidence?.assessment} · vzorka {item.confidence?.sample_size}</p>
        ))}
      </article>
      <article className="card">
        <h2>Dôkazy</h2>
        {(row.evidence || []).map((item) => <p key={item.id}>{item.detail}</p>)}
      </article>
      <article className="card">
        <h2>Korelácia</h2>
        {(row.correlation?.clusters || []).map((cluster) => (
          <p key={cluster.root_incident_id}>{cluster.root_incident_id}: {(cluster.member_ids || []).join(", ")}</p>
        ))}
      </article>
      <article className="card">
        <h2>Jira</h2>
        {(row.jira || []).length ? (row.jira || []).map((issue) => <p key={issue.key}>{issue.key} {issue.summary}</p>) : <p>Žiadne dostupné odporúčanie z Jiry.</p>}
      </article>
      <article className="card">
        <h2>Plán obnovy</h2>
        {(row.plan?.actions || []).map((action) => <p key={action.action}>{action.action}: {action.reasoning}</p>)}
        <p>Reštart zdravých závislých služieb: {row.plan?.restart_healthy_dependents ? "áno" : "nie"}</p>
      </article>
      <div className="toolbar">
        <button className="btn" type="button" onClick={() => request("/operations-workspace/intelligence/investigate?environment=default", { incident: null })}>Vyšetriť</button>
        <button className="btn" type="button" onClick={() => row.investigation_id && request("/operations-workspace/intelligence/postmortem?environment=default", { investigation_id: row.investigation_id })}>Postmortem</button>
        <button className="btn" type="button" onClick={() => request("/operations-workspace/intelligence/merge?environment=default", { member_ids: (row.correlation?.clusters || []).flatMap((cluster) => cluster.member_ids || []).slice(0, 2) })}>Zlúčiť</button>
        <button className="btn" type="button" onClick={() => request("/operations-workspace/intelligence/split?environment=default", { member_ids: [(row.correlation?.clusters || [])[0]?.member_ids?.[0]].filter(Boolean) })}>Rozdeliť</button>
        <button className="btn" type="button" onClick={() => request("/operations-workspace/intelligence/reopen?environment=default", { member_ids: [(row.correlation?.clusters || [])[0]?.root_incident_id].filter(Boolean) })}>Znova otvoriť</button>
        <button className="btn" type="button" onClick={() => request("/operations-workspace/intelligence/runbook/propose?environment=default", {})}>Navrhnúť runbook</button>
        <button className="btn" type="button" onClick={() => row.investigation_id && request("/operations-workspace/intelligence/postmortem/publish?environment=default", { investigation_id: row.investigation_id, issue_key: row.jira?.[0]?.key || "OPS-PREVIEW" })}>Publikovať postmortem</button>
        <button className="btn" type="button" disabled={!row.execution_authorized}>Vykonať</button>
        <button className="btn" type="button" disabled>Rollback</button>
      </div>
      <label className="field">Spätná väzba
        <select value={feedback} onChange={(event) => setFeedback(event.target.value)}>
          <option value="">Vyberte</option>
          <option value="correct_diagnosis">Správna diagnóza</option>
          <option value="incorrect_diagnosis">Nesprávna diagnóza</option>
          <option value="helpful_recommendation">Užitočné odporúčanie</option>
          <option value="ineffective_recommendation">Neúčinné odporúčanie</option>
        </select>
      </label>
      <button className="btn" type="button" disabled={!feedback || !row.investigation_id} onClick={() => request("/operations-workspace/intelligence/feedback?environment=default", { investigation_id: row.investigation_id, verdict: feedback })}>Uložiť spätnú väzbu</button>
    </section>
  );
}
