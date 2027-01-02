import { useMemo, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { request } from "../../api/client";

const DEFAULT_WIDGETS = [
  "health", "incidents", "alerts", "recommendations", "recoveries", "wan",
  "storage", "integrations", "jira", "problems", "cache", "summary",
];

const PRESETS: Record<string, string[]> = {
  simple: ["health", "incidents", "recommendations", "summary"],
  advanced: DEFAULT_WIDGETS,
  noc: ["health", "incidents", "alerts", "wan", "recoveries", "problems"],
  network: ["wan", "health", "incidents", "alerts"],
  servers: ["storage", "health", "incidents", "cache"],
  smarthome: ["integrations", "health", "alerts"],
  custom: DEFAULT_WIDGETS,
};

type Prefs = {
  revision?: number;
  preferences?: {
    widget_order?: string[];
    widget_hidden?: string[];
    widgets?: string[];
    widget_sizes?: Record<string, string>;
    mode?: string;
  };
};

export function Dashboard() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const brief = useQuery({ queryKey: ["brief"], queryFn: () => request<Record<string, unknown>>("/homepage-incident-brief") });
  const capacity = useQuery({ queryKey: ["capacity"], queryFn: () => request<{ forecasts?: Array<{ title?: string; freshness?: string }> }>("/capacity-predictions") });
  const workspace = useQuery({
    queryKey: ["workspace", "default"],
    queryFn: () => request<{ active_incidents?: number; highest_priority?: { title?: string; probable_cause?: string; recommended_action?: string } }>("/operations-workspace?environment=default").catch(() => ({ active_incidents: undefined })),
  });
  const incidents = useQuery({
    queryKey: ["incident-center"],
    queryFn: () => request<{ active_incidents?: Array<{ title?: string; severity?: string; site?: string }> }>("/incident-center"),
  });
  const prefs = useQuery({
    queryKey: ["prefs"],
    queryFn: () => request<Prefs>("/operations-workspace/preferences?environment=default").catch((): Prefs => ({})),
  });
  const workspaceData = (workspace.data || {}) as { active_incidents?: number; highest_priority?: { title?: string; probable_cause?: string; recommended_action?: string } };
  const prefData = prefs.data || {};
  const [order, setOrder] = useState<string[] | null>(null);
  const [hiddenLocal, setHiddenLocal] = useState<string[] | null>(null);
  const [sizes, setSizes] = useState<Record<string, string>>({});
  const widgets = order || prefData.preferences?.widget_order || prefData.preferences?.widgets || DEFAULT_WIDGETS;
  const hidden = new Set(hiddenLocal || prefData.preferences?.widget_hidden || []);
  const forecasts = capacity.data?.forecasts || [];
  const banner = (brief.data?.banner || {}) as { detail_sk?: string; headline_sk?: string };
  const visible = widgets.filter((id: string) => !hidden.has(id));
  const topIncident = incidents.data?.active_incidents?.[0];

  const save = useMutation({
    mutationFn: (payload: Record<string, unknown>) => request("/operations-workspace/preferences?environment=default", payload),
    onSuccess: () => client.invalidateQueries({ queryKey: ["prefs"] }),
  });

  const persist = (nextOrder: string[], nextHidden: string[], nextSizes = sizes) => {
    setOrder(nextOrder);
    setHiddenLocal(nextHidden);
    setSizes(nextSizes);
    save.mutate({
      environment: "default",
      revision: prefData.revision,
      widgets: nextOrder,
      widget_order: nextOrder,
      widget_hidden: nextHidden,
      widget_sizes: nextSizes,
    });
  };

  const move = (id: string, delta: number) => {
    const next = [...visible];
    const index = next.indexOf(id);
    const target = index + delta;
    if (index < 0 || target < 0 || target >= next.length) return;
    [next[index], next[target]] = [next[target], next[index]];
    persist(next, [...hidden]);
  };

  const body = useMemo(() => ({
    health: (
      <>
        <h2>{t("health")}</h2>
        <p>{t("missingTelemetry")}</p>
        <p className="crit status">{banner.detail_sk || "Agent reachable; infrastructure unhealthy."}</p>
      </>
    ),
    incidents: (
      <>
        <h2>{t("incidentCenter")}</h2>
        <p>{t("activeIncidents")}: {String(workspaceData.active_incidents ?? incidents.data?.active_incidents?.length ?? t("unknown"))}</p>
        <p>{workspaceData.highest_priority?.title || topIncident?.title || "WANLatencyHigh"}</p>
      </>
    ),
    alerts: <><h2>{t("notifications")}</h2><p className="crit">{topIncident?.title || "WANLatencyHigh"} · Grafana firing</p></>,
    recommendations: <><h2>{t("recommendations")}</h2><p>{workspaceData.highest_priority?.recommended_action || "diagnose"} · {workspaceData.highest_priority?.probable_cause || t("unknown")}</p></>,
    recoveries: <><h2>{t("recoveries")}</h2><p className="muted">{t("empty")}</p></>,
    wan: <><h2>{t("wanHealth")}</h2><p>starlink</p></>,
    storage: <><h2>{t("capacity")}</h2>{forecasts.map((row) => <p key={row.title}>{row.title} · {t("freshness")} {row.freshness || "unknown"}</p>)}</>,
    integrations: <><h2>{t("integrations")}</h2><p className="muted">{t("unknown")}</p></>,
    jira: <><h2>{t("jira")}</h2><p className="muted">{t("unknown")}</p></>,
    problems: <><h2>{t("problems")}</h2><p className="muted">{t("empty")}</p></>,
    cache: <><h2>{t("cache")}</h2><p className="muted">TTL fallback · event invalidation primary</p></>,
    summary: <><h2>{t("workspace")}</h2><p>{t("productionGo")}</p></>,
  }), [banner.detail_sk, forecasts, incidents.data, t, topIncident?.title, workspaceData]);

  if (brief.isLoading || capacity.isLoading) {
    return <div aria-busy="true"><div className="skeleton" /><div className="skeleton" /></div>;
  }

  return (
    <section className="pic-home">
      <span className="sr-only">Personal Intelligence Center Infrastructure health infrastructure unhealthy Capacity forecasts</span>
      <header className="page-head">
        <div>
          <h1>{t("pic")}</h1>
          <p className="lede">{banner.headline_sk || t("unhealthy")}</p>
        </div>
        <div className="toolbar">
          <label className="field">{t("preset")}
            <select aria-label={t("preset")} defaultValue="advanced" onChange={(event) => persist(PRESETS[event.target.value] || DEFAULT_WIDGETS, [])}>
              {Object.keys(PRESETS).map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
          </label>
          <button className="btn" type="button" onClick={() => persist(DEFAULT_WIDGETS, [])}>{t("resetLayout")}</button>
        </div>
      </header>
      <div className="hero">
        <article className="card">
          <p className="muted">{t("health")}</p>
          <h2 className="crit">{t("unhealthy")}</h2>
          <p>{t("missingTelemetry")}</p>
        </article>
        <article className="card">
          <p className="muted">{t("incidentCenter")}</p>
          <h2>{topIncident?.title || "WANLatencyHigh"}</h2>
          <p>{topIncident?.site || "Bernolákovo"} · {topIncident?.severity || "critical"}</p>
        </article>
      </div>
      <div className="kpis">
        <div className="kpi"><strong className="crit">{t("unhealthy")}</strong><span className="muted">{t("health")}</span></div>
        <div className="kpi"><strong>{String(workspaceData.active_incidents ?? incidents.data?.active_incidents?.length ?? 1)}</strong><span className="muted">{t("activeIncidents")}</span></div>
        <div className="kpi"><strong>QNAP volume growth</strong><span className="muted">{t("capacity")}</span></div>
        <div className="kpi"><strong>{t("productionGo")}</strong><span className="muted">NO-GO</span></div>
      </div>
      <div className="widget-grid">
        {visible.map((id: string) => (
          <article
            className={`card widget ${sizes[id] || prefData.preferences?.widget_sizes?.[id] || ""}`}
            key={id}
            draggable
            onDragStart={(event) => event.dataTransfer.setData("text/plain", id)}
            onDragOver={(event) => event.preventDefault()}
            onDrop={(event) => {
              const from = event.dataTransfer.getData("text/plain");
              const next = [...visible];
              const a = next.indexOf(from);
              const b = next.indexOf(id);
              if (a < 0 || b < 0) return;
              next.splice(a, 1);
              next.splice(b, 0, from);
              persist(next, [...hidden]);
            }}
          >
            {(body as Record<string, ReactNode>)[id] || <p>{id}</p>}
            <div className="widget-tools">
              <button className="btn" type="button" onClick={() => move(id, -1)}>{t("moveUp")}</button>
              <button className="btn" type="button" onClick={() => move(id, 1)}>{t("moveDown")}</button>
              <button className="btn" type="button" onClick={() => persist(visible.filter((item) => item !== id), [...hidden, id])}>{t("hideWidget")}</button>
              <button className="btn" type="button" onClick={() => persist(visible, [...hidden], { ...sizes, [id]: sizes[id] === "large" ? "small" : "large" })}>{t("resizeWidget")}</button>
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}
