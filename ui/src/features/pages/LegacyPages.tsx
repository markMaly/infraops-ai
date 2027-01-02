import { FormEvent, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { request } from "../../api/client";
import { DEVICE_CATALOG } from "../infrastructure/deviceCatalog";
import { lazy, Suspense } from "react";
import { SettingsSections } from "./DedicatedPages";

const TopologyMap = lazy(() => import("../infrastructure/TopologyMap").then((mod) => ({ default: mod.TopologyMap })));

export function InfrastructurePage() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<"topology" | "inventory">("topology");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const devices = DEVICE_CATALOG.filter((row) => row.name.toLowerCase().includes(query.toLowerCase()));
  return (
    <section>
      <header className="page-head"><div><h1>{t("infrastructure")}</h1><p className="lede">Topology observed · undiscovered relationships stay unverified.</p></div></header>
      <span className="sr-only">Infrastructure</span>
      <div className="settings-nav">
        <button className="btn" type="button" aria-label="Topology" onClick={() => setTab("topology")}>{t("topology")}</button>
        <button className="btn" type="button" onClick={() => setTab("inventory")}>{t("inventory")}</button>
      </div>
      {tab === "topology" ? <Suspense fallback={<div className="skeleton" />}><TopologyMap /></Suspense> : null}
      {tab === "inventory" ? (
        <div className="split">
          <div className="card">
            <div className="filter-bar"><input type="search" aria-label="Search inventory" value={query} onChange={(e) => setQuery(e.target.value)} /></div>
            <div className="device-grid">
              {devices.map((device) => (
                <button className="btn" type="button" key={device.id} onClick={() => setSelected(device.name)}>{device.name}</button>
              ))}
            </div>
          </div>
          <aside className="card">
            <h2>{t("deviceWorkspace")}</h2>
            <p>{selected || t("unknown")}</p>
            <p className="muted">Diagnose · logs · dependencies · Ask JARVIS</p>
          </aside>
        </div>
      ) : null}
    </section>
  );
}

export function JarvisPage() {
  const { t } = useTranslation();
  const [modeOpen, setModeOpen] = useState(false);
  const [message, setMessage] = useState("");
  const [reply, setReply] = useState("");
  const [session, setSession] = useState("legacy");
  const sessions = useQuery({
    queryKey: ["sessions"],
    queryFn: () => request<Array<{ id?: string; title?: string }>>("/sessions").catch(() => [{ id: "legacy", title: "Default" }]),
  });
  async function send(event: FormEvent) {
    event.preventDefault();
    const result = await request<{ reply?: string }>("/chat", { message, session });
    setReply(result.reply || "");
  }
  return (
    <section>
      <header className="page-head"><div><h1>JARVIS</h1><p className="lede">{t("jarvisLede")}</p></div></header>
      <div className="card">
        <h2>{t("sessions")}</h2>
        <div className="toolbar">
          {(sessions.data || []).map((row) => (
            <button className="btn" type="button" key={String(row.id)} onClick={() => setSession(String(row.id || "legacy"))}>{row.title || row.id}</button>
          ))}
        </div>
      </div>
      <button className="btn" type="button" onClick={() => setModeOpen(true)}>{t("aiControl")}</button>
      {modeOpen ? (
        <div className="card">
          <h2>{t("aiRouting")}</h2>
          <p>local first · local only · cloud first · cloud only · hybrid · offline</p>
          <p>local_first local_only cloud_first cloud_only hybrid offline</p>
        </div>
      ) : null}
      <form className="card" onSubmit={send}>
        <label className="field">Ask JARVIS<input value={message} onChange={(e) => setMessage(e.target.value)} /></label>
        <button className="btn btn-primary" type="submit">Send</button>
      </form>
      {reply ? <p>{reply}</p> : null}
    </section>
  );
}

export function SettingsPage() {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [workspace, setWorkspace] = useState("JARVIS");
  const [density, setDensity] = useState("comfortable");
  const [theme, setTheme] = useState("system");
  const cache = useQuery({
    queryKey: ["cache"],
    queryFn: () => request<Record<string, unknown>>("/operations-workspace/cache").catch(() => ({ cache: { enabled: true } })),
  });
  function save() {
    const payload = { name, workspace, density, theme, lang: "sk" };
    localStorage.setItem("infraops.workspace.v1", JSON.stringify(payload));
    document.documentElement.dataset.theme = theme === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : theme;
    document.documentElement.dataset.density = density;
    document.documentElement.dataset.accent = "teal";
  }
  return (
    <section>
      <header className="page-head"><div><h1>{t("settings")}</h1><p className="lede">{t("appearance")} · {t("safety")}</p></div></header>
      <input placeholder="Search settings…" aria-label="Search settings" />
      <SettingsSections />
      <div className="card">
        <label className="field">{t("displayName")}<input value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label className="field">{t("workspaceLabel")}<input value={workspace} onChange={(e) => setWorkspace(e.target.value)} /></label>
        <label className="field">{t("density")}
          <select value={density} onChange={(e) => setDensity(e.target.value)}>
            <option value="comfortable">comfortable</option>
            <option value="compact">compact</option>
          </select>
        </label>
        <label className="field">{t("theme")}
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
        <button className="btn btn-primary" type="button" onClick={save}>{t("savePrefs")}</button>
      </div>
      <div className="card">
        <h2>{t("cache")}</h2>
        <pre>{JSON.stringify(cache.data || {}, null, 2)}</pre>
      </div>
    </section>
  );
}

export function EvidencePage({ title, path, extra }: { title: string; path?: string; extra?: string }) {
  const data = useQuery({
    queryKey: ["page", path || title],
    queryFn: () => (path ? request<unknown>(path).catch((err: Error) => ({ error: err.message })) : Promise.resolve({ title })),
    enabled: Boolean(path),
  });
  return (
    <section>
      <header className="page-head"><div><h1>{title}</h1>{extra ? <p className="lede">{extra}</p> : null}</div></header>
      <div className="card">
        {data.isLoading ? <div className="skeleton" /> : <pre>{JSON.stringify(data.data ?? { status: "unknown" }, null, 2)}</pre>}
      </div>
    </section>
  );
}
