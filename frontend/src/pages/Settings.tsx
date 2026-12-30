import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthContext";
import { useTheme } from "../theme/ThemeContext";
import { getUserSettings, updateUserSettings } from "../api/settings";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

const DEFAULT_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8000/api/v1";

export default function Settings() {
  const { user, logout } = useAuth();
  const { theme, setTheme } = useTheme();

  const [baseUrl, setBaseUrl] = useState(DEFAULT_BASE);
  const [status, setStatus] = useState("Checking...");
  const [rps, setRps] = useState(10);
  const [timeoutSec, setTimeoutSec] = useState(30);
  const [retries, setRetries] = useState(2);
  const [saving, setSaving] = useState(false);
  const [activeTab, setActiveTab] = useState<"general" | "api" | "limits" | "team">("general");
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    getUserSettings()
      .then((s) => {
        if (cancelled) return;
        setTheme(s.appearance);
        setRps(s.requests_per_second);
        setTimeoutSec(s.http_timeout_seconds);
        setRetries(s.retries);
      })
      .catch(() => {
        /* fallback to defaults */
      });
    return () => {
      cancelled = true;
    };
  }, [setTheme]);

  useEffect(() => {
    fetch(baseUrl.replace(/\/api\/v1$/, "") + "/docs", { method: "HEAD" })
      .then((r) => setStatus(r.ok ? "Reachable" : `Responded ${r.status}`))
      .catch(() => setStatus("Not reachable"));
  }, [baseUrl]);

  const onSave = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setNotice(null);
    setError(null);
    try {
      await updateUserSettings({
        appearance: theme,
        requests_per_second: rps,
        http_timeout_seconds: timeoutSec,
        retries,
      });
      setNotice("Settings saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save settings.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={onSave} style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div className="page-header">
        <div>
          <h1 className="page-title">Settings</h1>
          <p className="page-subtitle">{notice ?? "All changes saved"}</p>
        </div>
        <div className="page-actions">
          <ThemeToggle />
          <button type="submit" className="btn-primary" disabled={saving}>
            {saving ? "Saving..." : "Save changes"}
          </button>
        </div>
      </div>

      {error && <div className="error" role="alert">{error}</div>}

      <div className="tab-group" role="tablist" aria-label="Settings sections">
        {(
          [
            { id: "general", label: "General" },
            { id: "api", label: "API connection" },
            { id: "limits", label: "Scan limits" },
            { id: "team", label: "Team and roles" },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={activeTab === tab.id}
            className={`tab-btn${activeTab === tab.id ? " active" : ""}`}
            style={{
              borderBottomColor: activeTab === tab.id ? "var(--brand-color)" : "transparent",
            }}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === "general" && (
        <div className="card" style={{ maxWidth: 680 }}>
          <h2>Appearance</h2>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 16 }}>
            <div>
              <div style={{ fontWeight: 600, fontSize: "0.86rem" }}>Theme</div>
              <p className="muted" style={{ margin: "2px 0 0" }}>
                Applies to every page on this device.
              </p>
            </div>
            <ThemeToggle />
          </div>
        </div>
      )}

      {activeTab === "api" && (
        <div className="card" style={{ maxWidth: 680 }}>
          <div className="card-title-row">
            <h2>API connection</h2>
            <StatusBadge label={status} />
          </div>
          <label className="field">
            <span>Base URL</span>
            <input
              type="text"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
            />
          </label>
        </div>
      )}

      {activeTab === "limits" && (
        <div className="card" style={{ maxWidth: 680 }}>
          <h2>Scan limits</h2>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <label className="field">
              <span>Requests per second</span>
              <input
                type="number"
                min={1}
                max={500}
                value={rps}
                onChange={(e) => setRps(Number(e.target.value))}
              />
            </label>
            <label className="field">
              <span>HTTP timeout, seconds</span>
              <input
                type="number"
                min={1}
                max={300}
                value={timeoutSec}
                onChange={(e) => setTimeoutSec(Number(e.target.value))}
              />
            </label>
            <label className="field">
              <span>Retries</span>
              <input
                type="number"
                min={0}
                max={10}
                value={retries}
                onChange={(e) => setRetries(Number(e.target.value))}
              />
            </label>
          </div>
        </div>
      )}

      {activeTab === "team" && (
        <div className="card" style={{ maxWidth: 680 }}>
          <h2>Team and roles</h2>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              padding: "6px 0 16px",
            }}
          >
            <span>{user?.email ?? "Not signed in"}</span>
            <StatusBadge label={user?.role ?? "User"} />
          </div>
          <div className="toolbar">
            <button
              type="button"
              className="btn-ghost"
              onClick={() => setNotice("Reviewer invitations are managed by your administrator.")}
            >
              Invite reviewer
            </button>
            {user && (
              <button type="button" className="btn-ghost" onClick={logout}>
                Log out
              </button>
            )}
          </div>
        </div>
      )}
    </form>
  );
}
