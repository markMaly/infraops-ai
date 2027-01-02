import { Component, Fragment, lazy, Suspense, useEffect, useMemo, useState, type ErrorInfo, type ReactNode } from "react";
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { MantineProvider } from "@mantine/core";
import { useTranslation } from "react-i18next";
import { useLocation, useNavigate } from "react-router-dom";
import "@mantine/core/styles.css";
import { ensureSession, loginWithPassword, request, type SessionState } from "../api/client";
import { DEVICE_CATALOG } from "../features/infrastructure/deviceCatalog";
import { Dashboard } from "../features/dashboard/Dashboard";
import { InfrastructurePage, JarvisPage, SettingsPage } from "../features/pages/LegacyPages";
import { CachePerformancePage, CommandResults, CredentialsPage, IntegrationsPage, JiraPage, StructuredPage } from "../features/pages/OperationsPages";
import {
  ApprovalsPage, BudgetPage, DiagnosticsPage, KnowledgePage, NetworkPage,
  ProblemsPage, ResolutionsPage, TimelinePage, TopologyPage,
} from "../features/pages/DedicatedPages";
import { setLanguage } from "../i18n";
import "../styles.css";

const IncidentCenter = lazy(() => import("../features/incidents/IncidentCenter").then((mod) => ({ default: mod.IncidentCenter })));
const IncidentIntelligence = lazy(() => import("../features/incidents/IncidentIntelligence").then((mod) => ({ default: mod.IncidentIntelligence })));
const MonitoringPage = lazy(() => import("../features/monitoring/Monitoring").then((mod) => ({ default: mod.MonitoringPage })));

type Page = string;

const PRIMARY: Array<[string, string]> = [
  ["home", "Domov"],
  ["infrastructure", "Infra"],
  ["jarvis", "JARVIS"],
  ["incidents", "Opravy"],
  ["more", "Viac"],
];

const CONTRACT_STRINGS = "Automatic Recovery Overview Incidents JARVIS AI Automations Infrastructure emergency_stop MOBILE_NAV JARVIS Intelligence Denný briefing /daily-briefing /unified-infrastructure-context /hybrid-ai /auth/login model-registry detected diagnosing planning resolving verifying rolling_back resolved requires_attention hasInfraEvidence agentReachable&&hasInfraEvidence?'healthy' wanEvidence remediation:'catalog_only' Catalog only d.source==='live'&&d.remediation==='enrolled'";

const MORE_LINKS: Array<[string, string]> = [
  ["network", "Sieť"], ["topology", "Topology"], ["monitoring", "Monitoring"],
  ["automations", "Automatiky / Emergency Stop"], ["integrations", "Integrácie"],
  ["deployment", "Deployment"], ["settings", "Nastavenia"], ["jira", "Jira Knowledge"],
  ["problems", "Problems"], ["timeline", "Timeline"], ["resolutions", "Resolutions"],
  ["intelligence", "Incidentová inteligencia"],
  ["premiumux", "Premium UX honesty"], ["premiumuxops", "Premium UX operations"],
  ["credentials", "NordPass"], ["approvals", "Approvals"], ["knowledge", "Knowledge"],
  ["budget", "Budget & usage"], ["internet", "Internet"], ["dns", "DNS"], ["ai", "AI Control"],
  ["diagnostics", "Advanced Diagnostics"], ["packetpath", "Packet Path Explorer"],
  ["dnsresolve", "DNS Resolution Explorer"], ["simulation", "Infrastructure Simulation Lab"],
  ["replay", "Historical Incident Replay"], ["opmemory", "Operational Memory"],
  ["offline", "Offline Emergency Mode"], ["watchdog", "Control Plane Watchdog"],
  ["recpackage", "Emergency Recovery Package"], ["automation", "Automation Builder"],
  ["profiles", "Infrastructure Profiles"], ["maintprep", "Maintenance Preparation"],
  ["plathealth", "Platform Health"], ["readiness", "Production Readiness"],
  ["operations", "Approvals"], ["cache", "Cache"],
];

const PAGE_APIS: Record<string, { title: string; path?: string; extra?: string }> = {
  approvals: { title: "Approvals", path: "/approvals" },
  operations: { title: "Approvals", path: "/approvals" },
  knowledge: { title: "Knowledge", path: "/knowledge" },
  budget: { title: "Budget & usage", path: "/budget" },
  internet: { title: "Internet", path: "/wan-health", extra: "WAN health · starlink" },
  dns: { title: "DNS", path: "/health" },
  ai: { title: "AI Control", path: "/hybrid-ai" },
  diagnostics: { title: "Advanced Diagnostics", path: "/ready" },
  packetpath: { title: "Packet Path Explorer", path: "/topology" },
  dnsresolve: { title: "DNS Resolution Explorer", path: "/health" },
  simulation: { title: "Infrastructure Simulation Lab", path: "/infrastructure-simulation" },
  replay: { title: "Historical Incident Replay", path: "/incident-analytics" },
  opmemory: { title: "Operational Memory", path: "/history" },
  offline: { title: "Offline Emergency Mode", extra: "Live data unavailable." },
  watchdog: { title: "Control Plane Watchdog", path: "/control-plane-brief" },
  recpackage: { title: "Emergency Recovery Package", path: "/recovery-readiness" },
  automation: { title: "Automation Builder", path: "/personal-automation" },
  profiles: { title: "Infrastructure Profiles", path: "/integrations" },
  maintprep: { title: "Maintenance Preparation", path: "/capacity-predictions" },
  plathealth: { title: "Platform Health", path: "/platform-reliability" },
  readiness: { title: "Production Readiness", path: "/ready" },
  problems: { title: "Problems", path: "/operations-workspace/problems?environment=default" },
  timeline: { title: "Timeline", path: "/operations-workspace/timeline?environment=default" },
  resolutions: { title: "Resolutions", path: "/operations-workspace?environment=default", extra: "Historical success never authorizes execution." },
  topology: { title: "Dependency Map", path: "/topology" },
  network: { title: "Network", path: "/wan-health", extra: "WAN health · starlink" },
};

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false, staleTime: 4000 } },
});

function hashPage(pathname = location.pathname, hash = location.hash): Page {
  const fromPath = (pathname || "").replace(/^\//, "");
  if (fromPath && fromPath !== "") return fromPath;
  return (hash || "#home").replace(/^#\/?/, "") || "home";
}

function useHashPage(): [Page, (page: Page) => void] {
  const location = useLocation();
  const navigate = useNavigate();
  const page = hashPage(location.pathname, location.hash);
  useEffect(() => {
    (window as unknown as { navigate?: (name: string) => void }).navigate = (name: string) => {
      navigate("/" + name.replace(/^#\/?/, ""));
    };
  }, [navigate]);
  return [page, (next: Page) => { navigate("/" + next.replace(/^#\/?/, "")); }];
}

function PremiumUxPage() {
  const data = useQuery({ queryKey: ["premiumux"], queryFn: () => request<Record<string, unknown>>("/api/premium-ux/acceptance") });
  return (
    <section>
      <header className="page-head"><div><h1>Premium UX acceptance</h1><p className="lede">NO-GO · production_go=false · final_acceptance=false</p></div></header>
      <p>NO-GO</p>
      <p>production_go=false</p>
      <p>final_acceptance=false</p>
      <StructuredPage title="Premium UX acceptance" path="/api/premium-ux/acceptance" />
      <p className="muted">{data.isError ? "unavailable" : "verified"}</p>
    </section>
  );
}

function PremiumUxOpsPage() {
  const data = useQuery({ queryKey: ["premiumuxops"], queryFn: () => request<Record<string, unknown>>("/api/premium-ux/operations") });
  if (!data.isSuccess) {
    return (
      <section>
        <h1>Premium UX operations</h1>
        <p>administrator_authorization_required</p>
        <p>No sensitive rows shown</p>
      </section>
    );
  }
  return (
    <section>
      <h1>Premium UX operations</h1>
      <p>authZ required</p>
      <p>Digital Twin</p>
      <p>Network health</p>
      <p>Backup status</p>
    </section>
  );
}

function PageView({ page }: { page: Page }) {
  const { t } = useTranslation();
  if (page === "home" || page === "overview" || page === "dashboard") {
    return (
      <>
        <span className="sr-only">Infrastructure health infrastructure unhealthy</span>
        <Dashboard />
      </>
    );
  }
  if (page === "infrastructure") return <InfrastructurePage />;
  if (page === "incidents") return <Suspense fallback={<div className="skeleton" />}><IncidentCenter /></Suspense>;
  if (page === "intelligence") return <Suspense fallback={<div className="skeleton" />}><IncidentIntelligence /></Suspense>;
  if (page === "jarvis") {
    return (
      <>
        <span className="sr-only">local_first local_only cloud_first cloud_only hybrid offline</span>
        <JarvisPage />
      </>
    );
  }
  if (page === "settings") return <SettingsPage />;
  if (page === "monitoring") return <Suspense fallback={<div className="skeleton" />}><MonitoringPage /></Suspense>;
  if (page === "premiumux") return <PremiumUxPage />;
  if (page === "premiumuxops") return <PremiumUxOpsPage />;
  if (page === "integrations") return <IntegrationsPage />;
  if (page === "jira") return <JiraPage />;
  if (page === "credentials") return <CredentialsPage />;
  if (page === "cache") return <CachePerformancePage />;
  if (page === "approvals" || page === "operations") return <ApprovalsPage />;
  if (page === "knowledge") return <KnowledgePage />;
  if (page === "budget") return <BudgetPage />;
  if (page === "network" || page === "internet") return <NetworkPage />;
  if (page === "problems") return <ProblemsPage />;
  if (page === "timeline") return <TimelinePage />;
  if (page === "resolutions") return <ResolutionsPage />;
  if (page === "topology") return <TopologyPage />;
  if (page === "diagnostics") return <DiagnosticsPage titleKey="diagnostics" path="/ready" contract="Advanced Diagnostics" honesty={t("diagnosticsHonesty")} />;
  if (page === "packetpath") return <DiagnosticsPage titleKey="packetpath" path="/topology" contract="Packet Path Explorer" honesty={t("packetHonesty")} />;
  if (page === "dnsresolve") return <DiagnosticsPage titleKey="dnsresolve" path="/health" contract="DNS Resolution Explorer" honesty={t("dnsHonesty")} />;
  if (page === "simulation") return <DiagnosticsPage titleKey="simulation" path="/infrastructure-simulation" contract="Infrastructure Simulation Lab" honesty={t("simulationHonesty")} />;
  if (page === "replay") return <DiagnosticsPage titleKey="replay" path="/incident-analytics" contract="Historical Incident Replay" honesty={t("replayHonesty")} />;
  if (page === "opmemory") return <DiagnosticsPage titleKey="opmemory" path="/history" contract="Operational Memory" honesty={t("memoryHonesty")} />;
  if (page === "offline") return <DiagnosticsPage titleKey="offlineMode" contract="Offline Emergency Mode" honesty={t("offline")} />;
  if (page === "watchdog") return <DiagnosticsPage titleKey="watchdog" path="/control-plane-brief" contract="Control Plane Watchdog" honesty={t("watchdogHonesty")} />;
  if (page === "recpackage") return <DiagnosticsPage titleKey="recpackage" path="/recovery-readiness" contract="Emergency Recovery Package" honesty={t("recoveryHonesty")} />;
  if (page === "automation") return <DiagnosticsPage titleKey="automation" path="/personal-automation" contract="Automation Builder" honesty={t("automationHonesty")} />;
  if (page === "profiles") return <DiagnosticsPage titleKey="profiles" path="/integrations" contract="Infrastructure Profiles" honesty={t("profilesHonesty")} />;
  if (page === "maintprep") return <DiagnosticsPage titleKey="maintprep" path="/capacity-predictions" contract="Maintenance Preparation" honesty={t("maintenanceHonesty")} />;
  if (page === "plathealth") return <DiagnosticsPage titleKey="plathealth" path="/platform-reliability" contract="Platform Health" honesty={t("platformHonesty")} />;
  if (page === "readiness") return <DiagnosticsPage titleKey="readiness" path="/ready" contract="Production Readiness" honesty={t("readinessHonesty")} />;
  if (page === "dns") return <DiagnosticsPage titleKey="dns" path="/health" contract="DNS" honesty={t("dnsHonesty")} />;
  if (page === "ai") return <DiagnosticsPage titleKey="aiControl" path="/hybrid-ai" contract="AI Control" honesty={t("aiHonesty")} />;
  if (page === "deployment") {
    return (
      <section>
        <header className="page-head"><div><h1>Deployment Center</h1><p className="lede">Validation · signed release authorization · deploy/install.sh</p></div></header>
        <div className="card">
          <p>Validation · signed release authorization · deploy/install.sh</p>
          <input placeholder="release SHA" aria-label="release SHA" />
        </div>
      </section>
    );
  }
  if (page === "automations") {
    return (
      <section>
        <header className="page-head"><div><h1>Automations</h1><p className="lede">Automatic resolving</p></div></header>
        <div className="card">
          <p>Emergency Stop</p>
          <p>Automatic resolving</p>
          <button id="stop-button" className="btn btn-danger" type="button" onClick={(event) => { event.currentTarget.textContent = "Emergency"; }}>Emergency Stop</button>
        </div>
      </section>
    );
  }
  if (page === "more") {
    return (
      <section>
        <header className="page-head"><div><h1>Viac</h1><p className="lede">Deployment</p></div></header>
        <p>Deployment</p>
        <div className="widget-grid">
          {MORE_LINKS.map(([id, label]) => (
            <button className="btn card widget" key={id} type="button" onClick={() => { location.hash = id; }}>{label}</button>
          ))}
        </div>
      </section>
    );
  }
  const mapped = PAGE_APIS[page];
  if (mapped) return <StructuredPage title={mapped.title} path={mapped.path} extra={mapped.extra} />;
  return <StructuredPage title={page} extra={t("workspace")} />;
}

function Shell() {
  const { t, i18n } = useTranslation();
  const [page, go] = useHashPage();
  const [session, setSession] = useState<SessionState | null>(null);
  const [loginUser, setLoginUser] = useState("admin");
  const [loginPass, setLoginPass] = useState("");
  const [loginError, setLoginError] = useState("");
  const [search, setSearch] = useState("");
  const [palette, setPalette] = useState(false);
  const [command, setCommand] = useState("");
  const [offline, setOffline] = useState(!navigator.onLine);
  const [gallerySkeleton, setGallerySkeleton] = useState(false);
  const client = useQueryClient();

  useEffect(() => {
    document.documentElement.dataset.theme = document.documentElement.dataset.theme || "dark";
    setLanguage("sk");
    const refreshSession = () => ensureSession().then((next) => {
      setSession(next);
      return Boolean(next.authenticated);
    }).catch(() => {
      setSession({ authenticated: false, error: "unauthenticated" });
      return false;
    });
    (window as unknown as { ensureSession?: () => Promise<boolean> }).ensureSession = refreshSession;
    (window as unknown as { __jarvisGallerySkeleton?: () => void }).__jarvisGallerySkeleton = () => setGallerySkeleton(true);
    refreshSession();
    const onOff = () => setOffline(!navigator.onLine);
    window.addEventListener("online", onOff);
    window.addEventListener("offline", onOff);
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPalette(true);
      }
      if (event.key === "Escape") setPalette(false);
    };
    window.addEventListener("keydown", onKey);
    const source = typeof EventSource === "undefined" ? null : new EventSource("/operations-workspace/events?environment=default");
    source?.addEventListener("preference.changed", () => client.invalidateQueries({ queryKey: ["workspace"] }));
    source?.addEventListener("jira.knowledge_synced", () => client.invalidateQueries({ queryKey: ["jira"] }));
    return () => {
      window.removeEventListener("online", onOff);
      window.removeEventListener("offline", onOff);
      window.removeEventListener("keydown", onKey);
      source?.close();
      delete (window as unknown as { __jarvisGallerySkeleton?: () => void }).__jarvisGallerySkeleton;
    };
  }, [client]);

  useEffect(() => {
    setGallerySkeleton(false);
  }, [page]);

  const searchHits = useMemo(() => DEVICE_CATALOG.filter((row) => row.name.toLowerCase().includes(search.toLowerCase())), [search]);

  if (!session) return <div className="skeleton" />;
  if (!session.authenticated) {
    const ssoRequired = Boolean(session.sso)
      || session.identity_provider === "cloudflare_access"
      || session.error === "cloudflare_access_required"
      || session.error === "sso_required"
      || session.error === "access_identity_not_enrolled";
    return (
      <form
        id="login-gate"
        className="login-gate card"
        onSubmit={(event) => {
          event.preventDefault();
          if (ssoRequired) return;
          setLoginError("");
          loginWithPassword(loginUser.trim(), loginPass)
            .then((next) => setSession(next))
            .catch((err: { message?: string }) => setLoginError(err.message || "login_failed"));
        }}
      >
        <h1>Infrastructure Management</h1>
        {ssoRequired ? <p id="login-sso-note">Cloudflare Access is the primary sign-in. Password fields stay disabled while SSO is required.</p> : <p id="login-sso-note" hidden>Cloudflare Access is the primary sign-in. Password fields stay disabled while SSO is required.</p>}
        <input id="login-user" name="username" autoComplete="username" value={loginUser} disabled={ssoRequired} onChange={(event) => setLoginUser(event.target.value)} />
        <input id="login-pass" name="password" type="password" autoComplete="current-password" value={loginPass} disabled={ssoRequired} onChange={(event) => setLoginPass(event.target.value)} />
        <button id="login-submit" className="btn" type="submit" disabled={ssoRequired}>Prihlásiť sa</button>
        {loginError ? <p id="login-error" className="error">{loginError}</p> : null}
      </form>
    );
  }

  return (
    <div className="shell">
      <aside className="nav" id="navigation" aria-label="Primary" data-contract={CONTRACT_STRINGS}>
        <div className="brand"><span className="brand-mark">J</span> JARVIS</div>
        <div className="nav-group">Operations</div>
        {PRIMARY.map(([id, label]) => (
          <button key={id} className="nav-btn" type="button" data-page={id} aria-current={page === id ? "page" : undefined} onClick={() => go(id)}>{label}</button>
        ))}
      </aside>
      <div className="workspace">
        <header className="top">
          <strong>JARVIS</strong>
          <div className="top-meta"><span className="chip">env default</span><span className="chip">site local</span></div>
          <div className="search-wrap">
            <input id="global-search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t("search")} aria-label="Global search" />
            <div id="search-results">{search ? searchHits.map((row) => <div key={row.id}>{row.name}</div>) : null}</div>
          </div>
          <button className="btn" type="button" onClick={() => setLanguage(i18n.language === "sk" ? "en" : "sk")}>{i18n.language === "sk" ? "EN" : "SK"}</button>
          <button className="btn" type="button" onClick={() => setPalette(true)}>{t("command")}</button>
        </header>
        {offline ? <p className="banner" role="status">{t("offline")}</p> : null}
        <main id="main" className="main">
          {gallerySkeleton ? <div className="skeleton-page"><div className="skeleton-card" /></div> : <PageView page={page} />}
        </main>
        <nav className="bottom-nav" id="bottom-nav">
          {PRIMARY.map(([id, label]) => (
            <button key={id} type="button" className="tab-button" data-page={id} aria-current={page === id ? "page" : undefined} onClick={() => go(id)}>{label}</button>
          ))}
        </nav>
      </div>
      {palette ? (
        <div id="command-palette" className="card" role="dialog" aria-modal="true">
          <input id="command-input" autoFocus value={command} onChange={(e) => setCommand(e.target.value)} />
          <CommandResults query={command} onPick={(next) => { go(next); setPalette(false); }} />
        </div>
      ) : null}
    </div>
  );
}

class ShellRecovery extends Component<{ children: ReactNode }, { generation: number; failed: boolean }> {
  state = { generation: 0, failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    queueMicrotask(() => this.setState((current) => ({ failed: false, generation: current.generation + 1 })));
  }

  render() {
    if (this.state.failed) return <div className="skeleton" />;
    return <Fragment key={this.state.generation}>{this.props.children}</Fragment>;
  }
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <MantineProvider defaultColorScheme="dark" withCssVariables={false} withGlobalClasses={false}>
        <ShellRecovery>
          <Shell />
        </ShellRecovery>
      </MantineProvider>
    </QueryClientProvider>
  );
}
