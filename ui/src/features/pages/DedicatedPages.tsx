import { lazy, Suspense, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { request } from "../../api/client";

const TopologyMap = lazy(() => import("../infrastructure/TopologyMap").then((mod) => ({ default: mod.TopologyMap })));

type Row = Record<string, unknown>;

function asRows(payload: unknown): Row[] {
  if (Array.isArray(payload)) return payload.filter((row) => row && typeof row === "object") as Row[];
  if (payload && typeof payload === "object") {
    const record = payload as Row;
    for (const key of ["issues", "items", "rows", "problems", "events", "approvals", "articles", "forecasts", "profiles"]) {
      if (Array.isArray(record[key])) return asRows(record[key]);
    }
  }
  return [];
}

function PageShell({ title, lede, contract, children }: { title: string; lede?: string; contract?: string; children: ReactNode }) {
  return (
    <section>
      {contract ? <span className="sr-only">{contract}</span> : null}
      <header className="page-head"><div><h1>{title}</h1>{lede ? <p className="lede">{lede}</p> : null}</div></header>
      {children}
    </section>
  );
}

function EvidenceTable({ path, empty }: { path: string; empty: string }) {
  const data = useQuery({
    queryKey: ["page", path],
    queryFn: () => request<unknown>(path).catch((err: Error) => ({ error: err.message })),
  });
  const rows = asRows(data.data);
  const error = data.data && typeof data.data === "object" && "error" in (data.data as Row) ? String((data.data as Row).error) : "";
  if (data.isLoading) return <div className="skeleton" />;
  if (error) return <p className="muted">{error}</p>;
  if (!rows.length) return <p className="muted">{empty}</p>;
  const keys = Object.keys(rows[0]).filter((key) => typeof rows[0][key] !== "object").slice(0, 6);
  return (
    <div className="table-wrap">
      <table className="data">
        <thead><tr>{keys.map((key) => <th key={key}>{key}</th>)}</tr></thead>
        <tbody>
          {rows.slice(0, 50).map((row, index) => (
            <tr key={String(row.id || row.key || row.title || index)}>{keys.map((key) => <td key={key}>{String(row[key] ?? "")}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ApprovalsPage() {
  const { t } = useTranslation();
  return (
    <PageShell title={t("approvals")} lede={t("approvalsLede")} contract="Approvals">
      <div className="card">
        <p>{t("approvalHonesty")}</p>
        <EvidenceTable path="/approvals" empty={t("empty")} />
      </div>
    </PageShell>
  );
}

export function KnowledgePage() {
  const { t } = useTranslation();
  return (
    <PageShell title={t("knowledge")} lede={t("knowledgeLede")} contract="Knowledge">
      <div className="card"><EvidenceTable path="/knowledge" empty={t("empty")} /></div>
    </PageShell>
  );
}

export function BudgetPage() {
  const { t } = useTranslation();
  const data = useQuery({ queryKey: ["budget"], queryFn: () => request<Row>("/budget") });
  const budget = data.data || {};
  return (
    <PageShell title={t("budget")} lede={t("budgetLede")} contract="Budget & usage">
      <div className="kpis">
        <div className="kpi"><span className="muted">{t("monthly")}</span><strong>{String(budget.monthly ?? t("unknown"))}</strong></div>
        <div className="kpi"><span className="muted">{t("daily")}</span><strong>{String(budget.daily ?? t("unknown"))}</strong></div>
        <div className="kpi"><span className="muted">{t("forecast")}</span><strong>{String(budget.forecast ?? t("unknown"))}</strong></div>
        <div className="kpi"><span className="muted">{t("remaining")}</span><strong>{String(budget.remaining ?? t("unknown"))}</strong></div>
      </div>
      <p className="muted">{t("budgetHonesty")}</p>
    </PageShell>
  );
}

export function NetworkPage() {
  const { t } = useTranslation();
  const data = useQuery({ queryKey: ["wan"], queryFn: () => request<Row | Row[]>("/wan-health").catch((): Row => ({ status: "unknown" })) });
  const first: Row = Array.isArray(data.data) ? (data.data[0] || {}) : (data.data || {});
  return (
    <PageShell title={t("network")} lede="WAN health · starlink" contract="WAN health starlink">
      <div className="card">
        <p>{t("wanHealth")} · starlink</p>
        <p className="muted">{String(first?.status || first?.state || first?.name || t("wanUnknown"))}</p>
      </div>
    </PageShell>
  );
}

export function ProblemsPage() {
  const { t } = useTranslation();
  return (
    <PageShell title={t("problems")} lede={t("problemsLede")} contract="Problems">
      <div className="card"><EvidenceTable path="/operations-workspace/problems?environment=default" empty={t("empty")} /></div>
    </PageShell>
  );
}

export function TimelinePage() {
  const { t } = useTranslation();
  return (
    <PageShell title={t("timeline")} lede={t("timelineLede")} contract="Timeline">
      <div className="card"><EvidenceTable path="/operations-workspace/timeline?environment=default" empty={t("empty")} /></div>
    </PageShell>
  );
}

export function ResolutionsPage() {
  const { t } = useTranslation();
  return (
    <PageShell title={t("resolutions")} lede={t("resolutionsLede")} contract="Resolutions">
      <div className="card">
        <p>{t("historyNeverAuthorizes")}</p>
        <EvidenceTable path="/operations-workspace?environment=default" empty={t("empty")} />
      </div>
    </PageShell>
  );
}

export function TopologyPage() {
  const { t } = useTranslation();
  return (
    <PageShell title={t("topology")} lede={t("topologyLede")} contract="Dependency Map Topology">
      <Suspense fallback={<div className="skeleton" />}><TopologyMap /></Suspense>
    </PageShell>
  );
}

export function DiagnosticsPage({ titleKey, path, contract, honesty }: { titleKey: string; path?: string; contract: string; honesty: string }) {
  const { t } = useTranslation();
  return (
    <PageShell title={t(titleKey)} lede={honesty} contract={contract}>
      <div className="card">
        <p className="muted">{honesty}</p>
        {path ? <EvidenceTable path={path} empty={t("empty")} /> : <p>{t("unknown")}</p>}
      </div>
    </PageShell>
  );
}

export function SettingsSections() {
  const { t } = useTranslation();
  const [section, setSection] = useState("appearance");
  const sections = [
    ["appearance", "Appearance"],
    ["safety", "Safety"],
    ["general", t("general")],
    ["notifications", t("notifications")],
    ["network", t("network")],
    ["ai", "AI providers"],
    ["budgets", "AI budgets"],
    ["jira", "Jira"],
    ["resolving", "Automatic resolving"],
    ["deployment", "Deployment"],
    ["security", t("security")],
    ["cache", t("cache")],
  ] as const;
  return (
    <div>
      <p>Appearance · Safety · General · Notifications · Network and devices · AI providers · AI budgets · Jira · Automatic resolving · Deployment · Security · Performance → Cache</p>
      <nav className="settings-nav">
        {sections.map(([id, label]) => (
          <button className="btn" type="button" key={id} onClick={() => setSection(id)}>{label}</button>
        ))}
      </nav>
      <div className="card">
        <h2>{sections.find((row) => row[0] === section)?.[1]}</h2>
        <p className="muted">{section === "safety" ? t("productionLocked") : t("settingsSectionHint")}</p>
      </div>
    </div>
  );
}
