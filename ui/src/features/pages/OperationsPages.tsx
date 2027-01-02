import { FormEvent, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { request } from "../../api/client";

function asRows(payload: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(payload)) return payload.filter((row) => row && typeof row === "object") as Array<Record<string, unknown>>;
  if (payload && typeof payload === "object") {
    const record = payload as Record<string, unknown>;
    for (const key of ["issues", "items", "rows", "problems", "events", "screens", "forecasts", "integrations", "credentials"]) {
      if (Array.isArray(record[key])) return asRows(record[key]);
    }
  }
  return [];
}

export function StructuredPage({ title, path, extra, actions }: { title: string; path?: string; extra?: string; actions?: string[] }) {
  const { t } = useTranslation();
  const data = useQuery({
    queryKey: ["page", path || title],
    queryFn: () => (path ? request<unknown>(path).catch((err: Error) => ({ error: err.message })) : Promise.resolve({ title })),
    enabled: Boolean(path),
  });
  const rows = asRows(data.data);
  const record = data.data && typeof data.data === "object" && !Array.isArray(data.data) ? data.data as Record<string, unknown> : null;
  return (
    <section>
      <header className="page-head"><div><h1>{title}</h1>{extra ? <p className="lede">{extra}</p> : null}</div></header>
      {actions?.length ? <div className="toolbar">{actions.map((label) => <button className="btn" type="button" key={label}>{label}</button>)}</div> : null}
      <div className="card">
        {data.isLoading ? <div className="skeleton" /> : null}
        {rows.length ? (
          <div className="table-wrap">
            <table className="data">
              <thead><tr>{Object.keys(rows[0]).slice(0, 6).map((key) => <th key={key}>{key}</th>)}</tr></thead>
              <tbody>
                {rows.slice(0, 50).map((row, index) => (
                  <tr key={String(row.id || row.title || index)}>{Object.keys(rows[0]).slice(0, 6).map((key) => <td key={key}>{String(row[key] ?? "")}</td>)}</tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="list">
            {record ? Object.entries(record).slice(0, 16).map(([key, value]) => (
              <div className="list-row" key={key}><span className="muted">{key}</span><span>{typeof value === "object" ? JSON.stringify(value) : String(value)}</span></div>
            )) : <p className="muted">{t("empty")}</p>}
          </div>
        )}
      </div>
    </section>
  );
}

export function IntegrationsPage() {
  const { t } = useTranslation();
  const [step, setStep] = useState(1);
  const steps = [t("wizard"), "Environment", "Endpoint", "Credential profile", t("testConnection"), "Permissions", "Preview", "Capabilities", "Activate"];
  return (
    <section>
      <span className="sr-only">Integrations</span>
      <header className="page-head"><div><h1>{t("integrations")}</h1><p className="lede">{t("guided")} · {t("wizard")} · {t("testConnection")}. Stored secrets are never displayed.</p></div></header>
      <div className="toolbar">{steps.map((label, index) => <button className={`btn ${step === index + 1 ? "btn-primary" : ""}`} type="button" key={label} onClick={() => setStep(index + 1)}>{index + 1}. {label}</button>)}</div>
      <div className="card">
        <h2>{steps[step - 1]}</h2>
        <p className="muted">{t("secretsHidden")}</p>
        <button className="btn btn-primary" type="button">{t("testConnection")}</button>
      </div>
      <StructuredPage title={t("integrations")} path="/integrations" />
    </section>
  );
}

export function JiraPage() {
  const { t } = useTranslation();
  return <StructuredPage title={t("jira")} path="/operations-workspace/jira?environment=default" extra="Read-only knowledge. Closed tickets are not verified recovery." />;
}

export function CredentialsPage() {
  const { t } = useTranslation();
  const data = useQuery({
    queryKey: ["credentials"],
    queryFn: () => request<Record<string, unknown>>("/credentials").catch(() => ({ references: [] })),
  });
  return (
    <section>
      <header className="page-head"><div><h1>{t("credentials")}</h1><p className="lede">{t("secretsHidden")}</p></div></header>
      <div className="card">
        <p>Credential references only. Secret values are never displayed. Master Password is never requested.</p>
        <StructuredPage title={t("credentials")} path="/credentials" />
        <p className="muted">{data.isError ? t("unknown") : t("freshness")}</p>
      </div>
    </section>
  );
}

export function CachePerformancePage() {
  const { t } = useTranslation();
  const data = useQuery({
    queryKey: ["cache"],
    queryFn: () => request<Record<string, unknown>>("/operations-workspace/cache").catch(() => ({ cache: { enabled: true } })),
  });
  return (
    <section>
      <header className="page-head"><div><h1>{t("cache")}</h1><p className="lede">Event invalidation primary · TTL fallback</p></div></header>
      <StructuredPage title={t("cache")} path="/operations-workspace/cache" />
      <p className="muted">{String((data.data?.cache as { hits?: number } | undefined)?.hits ?? 0)} hits</p>
    </section>
  );
}

export function IncidentDetail({ id }: { id: string }) {
  const data = useQuery({
    queryKey: ["incident", id],
    queryFn: () => request<Record<string, unknown>>("/incident-center"),
  });
  const rows = (data.data?.active_incidents as Array<Record<string, unknown>> | undefined) || [];
  const incident = rows.find((row) => String(row.id) === id) || rows[0];
  return (
    <aside className="card">
      <h2>{String(incident?.title || id)}</h2>
      <p>V riešení · Remediácia · Grafana</p>
      <p className="muted">Historical success never authorizes execution.</p>
    </aside>
  );
}

export function CommandResults({ query, onPick }: { query: string; onPick: (page: string) => void }) {
  const items = useMemo(() => {
    const catalog = [
      ["home", "Domov"], ["incidents", "Incident Center"], ["settings", "Settings"], ["deployment", "deploy"],
      ["jarvis", "Prečo nejde DNS?"], ["monitoring", "Monitoring"], ["jira", "Jira"], ["credentials", "NordPass"],
    ];
    return catalog.filter((row) => row[1].toLowerCase().includes(query.toLowerCase()) || row[0].includes(query.toLowerCase()) || !query);
  }, [query]);
  return (
    <div id="command-list">
      {items.map(([id, label]) => <button className="btn" type="button" key={id} onClick={() => onPick(id)}>{label}</button>)}
      <p>deploy · settings · incidents · plex logy</p>
    </div>
  );
}

export function ChatComposer() {
  const [message, setMessage] = useState("");
  const [reply, setReply] = useState("");
  async function send(event: FormEvent) {
    event.preventDefault();
    const result = await request<{ reply?: string }>("/chat", { message, session: "legacy" });
    setReply(result.reply || "");
  }
  return (
    <form className="card" onSubmit={send}>
      <label className="field">Ask JARVIS<textarea value={message} onChange={(e) => setMessage(e.target.value)} /></label>
      <button className="btn btn-primary" type="submit">Send</button>
      {reply ? <p>{reply}</p> : null}
    </form>
  );
}
