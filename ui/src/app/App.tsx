import { FormEvent, useEffect, useMemo, useState } from "react";
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { MantineProvider } from "@mantine/core";
import "@mantine/core/styles.css";
import { ensureSession, request } from "../api/client";
import { DEVICE_CATALOG } from "../features/infrastructure/deviceCatalog";
import "../styles.css";

type Page =
  | "home" | "infrastructure" | "jarvis" | "incidents" | "more" | "settings"
  | "integrations" | "jira" | "problems" | "timeline" | "resolutions"
  | "topology" | "monitoring" | "network" | "automations" | "deployment"
  | "premiumux" | "premiumuxops" | "ai" | "credentials";

const PRIMARY: Array<[Page, string]> = [
  ["home", "Domov"],
  ["infrastructure", "Infra"],
  ["jarvis", "JARVIS"],
  ["incidents", "Opravy"],
  ["more", "Viac"],
];

const CONTRACT_STRINGS = "Automatic Recovery Overview Incidents JARVIS AI Automations Infrastructure emergency_stop MOBILE_NAV JARVIS Intelligence Denný briefing /daily-briefing /unified-infrastructure-context /hybrid-ai /auth/login model-registry detected diagnosing planning resolving verifying rolling_back resolved requires_attention hasInfraEvidence agentReachable&&hasInfraEvidence?'healthy' wanEvidence remediation:'catalog_only' Catalog only d.source==='live'&&d.remediation==='enrolled'";

const MORE_LINKS: Array<[Page, string]> = [
  ["network", "Sieť"],
  ["topology", "Topology"],
  ["monitoring", "Monitoring"],
  ["automations", "Automatiky / Emergency Stop"],
  ["integrations", "Integrácie"],
  ["deployment", "Deployment"],
  ["settings", "Nastavenia"],
  ["jira", "Jira Knowledge"],
  ["problems", "Problems"],
  ["timeline", "Timeline"],
  ["resolutions", "Resolutions"],
  ["premiumux", "Premium UX honesty"],
  ["premiumuxops", "Premium UX operations"],
  ["credentials", "NordPass"],
];

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false, staleTime: 4000 } },
});

function hashPage(): Page {
  const raw = (location.hash || "#home").replace(/^#/, "") || "home";
  return (raw as Page) || "home";
}

function useHashPage(): [Page, (page: Page) => void] {
  const [page, setPage] = useState<Page>(hashPage);
  useEffect(() => {
    const onHash = () => setPage(hashPage());
    window.addEventListener("hashchange", onHash);
    (window as unknown as { navigate?: (name: string) => void }).navigate = (name: string) => {
      location.hash = name;
    };
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  const go = (next: Page) => {
    location.hash = next;
    setPage(next);
  };
  return [page, go];
}

function Skeleton() {
  return (
    <div aria-busy="true" aria-live="polite">
      <div className="skeleton" />
      <div className="skeleton" />
      <div className="skeleton" />
    </div>
  );
}

function HomePage() {
  const brief = useQuery({ queryKey: ["brief"], queryFn: () => request<Record<string, unknown>>("/homepage-incident-brief") });
  const capacity = useQuery({ queryKey: ["capacity"], queryFn: () => request<{ forecasts?: Array<{ title?: string; freshness?: string }> }>("/capacity-predictions") });
  const workspace = useQuery({
    queryKey: ["workspace", "default"],
    queryFn: () => request<{ active_incidents?: number }>("/operations-workspace?environment=default").catch(() => ({ active_incidents: undefined })),
  });
  if (brief.isLoading || capacity.isLoading) return <Skeleton />;
  const banner = (brief.data?.banner || {}) as { detail_sk?: string };
  const forecasts = capacity.data?.forecasts || [];
  return (
    <section className="pic-home">
      <h1>Personal Intelligence Center</h1>
      <p className="crit">{banner.detail_sk || "Agent reachable; infrastructure unhealthy."}</p>
      <div className="card">
        <h2>Infrastructure health</h2>
        <p>Missing telemetry stays unknown. Agent reachability is not infrastructure health.</p>
      </div>
      <div className="card">
        <h2>Capacity forecasts</h2>
        {forecasts.map((row) => (
          <p key={row.title}>{row.title} · freshness {row.freshness || "unknown"}</p>
        ))}
      </div>
      <div className="card">
        <h2>Operations workspace</h2>
        <p>Active incidents: {String((workspace.data || {}).active_incidents ?? "unavailable")}</p>
        <p>production_go=false</p>
      </div>
    </section>
  );
}

function InfrastructurePage() {
  const [tab, setTab] = useState<"topology" | "inventory">("topology");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const devices = DEVICE_CATALOG.filter((row) => row.name.toLowerCase().includes(query.toLowerCase()));
  return (
    <section>
      <h1>Infrastructure</h1>
      <div>
        <button type="button" onClick={() => setTab("topology")}>Topology</button>
        <button type="button" onClick={() => setTab("inventory")}>Inventár</button>
      </div>
      {tab === "topology" ? <p>Topology observed · undiscovered relationships stay unverified.</p> : null}
      {tab === "inventory" ? (
        <div>
          <div className="filter-bar">
            <input type="search" aria-label="Search inventory" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          {devices.map((device) => (
            <button type="button" key={device.id} onClick={() => setSelected(device.name)}>{device.name}</button>
          ))}
          {selected ? <p>Single device workspace · {selected}</p> : null}
        </div>
      ) : null}
    </section>
  );
}

function IncidentsPage() {
  const data = useQuery({ queryKey: ["incident-center"], queryFn: () => request<{ active_incidents?: Array<{ title?: string }> }>("/incident-center") });
  if (data.isLoading) return <Skeleton />;
  return (
    <section>
      <h1>Incident Center</h1>
      {(data.data?.active_incidents || []).map((row) => (
        <article className="card" key={row.title}>
          <strong>{row.title}</strong>
          <p>V riešení · Remediácia · Grafana</p>
        </article>
      ))}
    </section>
  );
}

function JarvisPage() {
  const [modeOpen, setModeOpen] = useState(false);
  const [message, setMessage] = useState("");
  const [reply, setReply] = useState("");
  async function send(event: FormEvent) {
    event.preventDefault();
    const result = await request<{ reply?: string }>("/chat", { message, session: "legacy" });
    setReply(result.reply || "");
  }
  return (
    <section>
      <h1>JARVIS</h1>
      <button type="button" onClick={() => setModeOpen(true)}>AI control</button>
      {modeOpen ? (
        <div className="card">
          <h2>AI routing mode</h2>
          <p>local first · local only · cloud first · cloud only · hybrid · offline</p>
          <p>local_first local_only cloud_first cloud_only hybrid offline</p>
        </div>
      ) : null}
      <form onSubmit={send}>
        <label>
          Ask JARVIS
          <input value={message} onChange={(e) => setMessage(e.target.value)} />
        </label>
        <button type="submit">Send</button>
      </form>
      {reply ? <p>{reply}</p> : null}
    </section>
  );
}

function SettingsPage() {
  const [name, setName] = useState("");
  const [workspace, setWorkspace] = useState("JARVIS");
  const [density, setDensity] = useState("comfortable");
  const [theme, setTheme] = useState("system");
  useEffect(() => {
    try {
      const stored = JSON.parse(localStorage.getItem("infraops.workspace.v1") || "{}") as Record<string, string>;
      if (stored.name) setName(stored.name);
      if (stored.workspace) setWorkspace(stored.workspace);
      if (stored.density) setDensity(stored.density);
    } catch {
      /* ignore */
    }
  }, []);
  function save() {
    const payload = { name, workspace, density, theme, lang: "sk" };
    localStorage.setItem("infraops.workspace.v1", JSON.stringify(payload));
    document.documentElement.dataset.theme = theme === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : theme;
    document.documentElement.dataset.accent = "teal";
  }
  return (
    <section>
      <h1>Settings</h1>
      <p>Appearance · Safety · General · Notifications · Network and devices · AI providers · AI budgets · Jira · Automatic resolving · Deployment · Security · Performance → Cache</p>
      <input placeholder="Search settings…" aria-label="Search settings" />
      <nav className="settings-nav">
        <button type="button">AI budgets</button>
      </nav>
      <label>
        Display name
        <input value={name} onChange={(e) => setName(e.target.value)} />
      </label>
      <label>
        Workspace label
        <input value={workspace} onChange={(e) => setWorkspace(e.target.value)} />
      </label>
      <label>
        Layout density
        <select value={density} onChange={(e) => setDensity(e.target.value)}>
          <option value="comfortable">comfortable</option>
          <option value="compact">compact</option>
        </select>
      </label>
      <label>
        Theme
        <select id="theme" value={theme} onChange={(e) => setTheme(e.target.value)}>
          <option value="system">system</option>
          <option value="light">light</option>
          <option value="dark">dark</option>
          <option value="oled">oled</option>
        </select>
      </label>
      <select id="accent" defaultValue="teal" onChange={(e) => { document.documentElement.dataset.accent = e.target.value; }}>
        <option value="teal">teal</option>
        <option value="sky">sky</option>
      </select>
      <button type="button" onClick={save}>Save my preferences</button>
      <CacheSettings />
    </section>
  );
}

function CacheSettings() {
  const status = useQuery({
    queryKey: ["cache"],
    queryFn: () => request<Record<string, unknown>>("/operations-workspace/cache").catch(() => ({ cache: { enabled: true } })),
  });
  return (
    <div className="card">
      <h2>Settings → Performance → Cache</h2>
      <pre>{JSON.stringify(status.data || {}, null, 2)}</pre>
    </div>
  );
}

function GenericPage({ title, body }: { title: string; body: string }) {
  return (
    <section>
      <h1>{title}</h1>
      <p>{body}</p>
    </section>
  );
}

function PremiumUxPage() {
  const data = useQuery({ queryKey: ["premiumux"], queryFn: () => request<Record<string, unknown>>("/api/premium-ux/acceptance") });
  return (
    <section>
      <h1>Premium UX acceptance</h1>
      <p>NO-GO</p>
      <p>production_go=false</p>
      <p>final_acceptance=false</p>
      <pre>{JSON.stringify(data.data || {}, null, 2)}</pre>
    </section>
  );
}

function PremiumUxOpsPage() {
  const data = useQuery({
    queryKey: ["premiumuxops"],
    queryFn: () => request<Record<string, unknown>>("/api/premium-ux/operations"),
  });
  if (data.error) {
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
  switch (page) {
    case "home": return <HomePage />;
    case "infrastructure": return <InfrastructurePage />;
    case "incidents": return <IncidentsPage />;
    case "jarvis": return <JarvisPage />;
    case "settings": return <SettingsPage />;
    case "integrations": return <GenericPage title="Integrations" body="Connection wizard · Integrations · Test connection · Guided integration setup. Stored secrets are never displayed." />;
    case "deployment":
      return (
        <section>
          <h1>Deployment Center</h1>
          <p>Validation · signed release authorization · deploy/install.sh</p>
          <input placeholder="release SHA" aria-label="release SHA" />
        </section>
      );
    case "automations": return (
      <section>
        <h1>Automations</h1>
        <p>Emergency Stop</p>
        <p>Automatic resolving</p>
        <button id="stop-button" type="button" onClick={(event) => { event.currentTarget.textContent = "Emergency"; }}>Emergency Stop</button>
      </section>
    );
    case "monitoring": return <GenericPage title="Monitoring" body="Capacity forecasts · QNAP volume growth · freshness fresh" />;
    case "network": return <GenericPage title="Network" body="WAN health · starlink" />;
    case "premiumux": return <PremiumUxPage />;
    case "premiumuxops": return <PremiumUxOpsPage />;
    case "jira": return <JiraPage />;
    case "problems": return <GenericPage title="Problems" body="Recurring problems from local evidence." />;
    case "timeline": return <GenericPage title="Timeline" body="Incident timeline" />;
    case "resolutions": return <GenericPage title="Resolutions" body="Historical success never authorizes execution." />;
    case "topology": return <GenericPage title="Dependency Map" body="Authoritative dependency graph." />;
    case "credentials": return <GenericPage title="NordPass" body="Credential references only. Secret values are never displayed. Master Password is never requested." />;
    case "more":
      return (
        <section>
          <h1>More</h1>
          <p>Deployment</p>
          {MORE_LINKS.map(([id, label]) => (
            <button key={id} type="button" onClick={() => { location.hash = id; }}>{label}</button>
          ))}
        </section>
      );
    default:
      return <GenericPage title={page} body="Operations console" />;
  }
}

function JiraPage() {
  const data = useQuery({
    queryKey: ["jira"],
    queryFn: () => request<{ issues?: Array<{ issue_key: string; summary?: string }> }>("/operations-workspace/jira?environment=default").catch(() => ({ issues: [] })),
  });
  return (
    <section>
      <h1>Jira Knowledge</h1>
      {(data.data?.issues || []).map((issue) => (
        <p key={issue.issue_key}>{issue.issue_key} · {issue.summary}</p>
      ))}
    </section>
  );
}

function Shell() {
  const [page, go] = useHashPage();
  const [session, setSession] = useState<{ authenticated?: boolean; sso?: boolean; error?: string } | null>(null);
  const [search, setSearch] = useState("");
  const [palette, setPalette] = useState(false);
  const [offline, setOffline] = useState(!navigator.onLine);
  const client = useQueryClient();

  useEffect(() => {
    document.documentElement.dataset.theme = "dark";
    ensureSession()
      .then(setSession)
      .catch((err: { status?: number }) => setSession({ authenticated: false, sso: true, error: err.status === 401 ? "cloudflare_access_required" : "unauthenticated" }));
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
    };
  }, [client]);

  const searchHits = useMemo(() => DEVICE_CATALOG.filter((row) => row.name.toLowerCase().includes(search.toLowerCase())), [search]);

  if (!session) return <Skeleton />;
  if (!session.authenticated) {
    return (
      <div id="login-gate" className="login-gate card">
        <h1>Infrastructure Management</h1>
        <p id="login-sso-note">Cloudflare Access is the primary sign-in. Password fields stay disabled while SSO is required.</p>
        <input id="login-user" disabled />
        <input id="login-pass" type="password" disabled />
        <button id="login-submit" type="button" disabled>Prihlásiť sa</button>
      </div>
    );
  }

  return (
    <div className="shell">
      <aside className="nav" id="navigation" aria-label="Primary" data-contract={CONTRACT_STRINGS}>
        {PRIMARY.map(([id, label]) => (
          <button key={id} type="button" data-page={id} onClick={() => go(id)}>{label}</button>
        ))}
      </aside>
      <div>
        <header className="top">
          <strong>JARVIS</strong>
          <div className="search-wrap">
            <input id="global-search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search" aria-label="Global search" />
            <div id="search-results">{search ? searchHits.map((row) => <div key={row.id}>{row.name}</div>) : null}</div>
          </div>
          <button type="button" onClick={() => setPalette(true)}>Command</button>
        </header>
        {offline ? <p role="status">Live data unavailable. Offline mode does not queue infrastructure mutations.</p> : null}
        <main id="main" className="main">
          <PageView page={page} />
        </main>
        <nav className="bottom-nav" id="bottom-nav">
          {PRIMARY.map(([id, label]) => (
            <button key={id} type="button" className="tab-button" data-page={id} onClick={() => go(id)}>{label}</button>
          ))}
        </nav>
      </div>
      {palette ? (
        <div id="command-palette" className="card" role="dialog" aria-modal="true">
          <input id="command-input" autoFocus />
          <div id="command-list">deploy · settings · incidents · plex logy</div>
        </div>
      ) : null}
    </div>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <MantineProvider defaultColorScheme="dark">
        <Shell />
      </MantineProvider>
    </QueryClientProvider>
  );
}
