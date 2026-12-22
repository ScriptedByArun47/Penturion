import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthContext";
import StatusBadge from "../components/common/StatusBadge";

const DEFAULT_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8000/api/v1";
const SETTINGS_KEY = "penturion_scan_limits_v1";

export default function Settings() {
  const { user, logout } = useAuth();
  const [baseUrl, setBaseUrl] = useState(DEFAULT_BASE);
  const [status, setStatus] = useState("Checking...");
  const [rps, setRps] = useState("10");
  const [timeoutSec, setTimeoutSec] = useState("30");
  const [retries, setRetries] = useState("2");
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    try {
      const saved = localStorage.getItem(SETTINGS_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as { rps?: string; timeoutSec?: string; retries?: string };
        if (parsed.rps) setRps(parsed.rps);
        if (parsed.timeoutSec) setTimeoutSec(parsed.timeoutSec);
        if (parsed.retries) setRetries(parsed.retries);
      }
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    fetch(baseUrl.replace(/\/api\/v1$/, "") + "/docs", { method: "HEAD" })
      .then((r) => setStatus(r.ok ? "Reachable" : `Responded ${r.status}`))
      .catch(() => setStatus("Not reachable"));
  }, [baseUrl]);

  const onSave = (e: FormEvent) => {
    e.preventDefault();
    try {
      localStorage.setItem(SETTINGS_KEY, JSON.stringify({ rps, timeoutSec, retries }));
      setNotice("Settings saved.");
    } catch {
      setNotice("Unable to persist settings in browser storage.");
    }
  };

  return (
    <form onSubmit={onSave} style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <div className="page-header">
        <div>
          <h1 className="page-title">Settings</h1>
        </div>
      </div>

      {notice && <div className="notice" role="status">{notice}</div>}

      <div className="card">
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

      <div className="card">
        <h2>Scan limits</h2>
        <div className="grid3">
          <label className="field">
            <span>Requests per second</span>
            <input
              type="number"
              min={1}
              value={rps}
              onChange={(e) => setRps(e.target.value)}
            />
          </label>
          <label className="field">
            <span>Timeout, seconds</span>
            <input
              type="number"
              min={1}
              value={timeoutSec}
              onChange={(e) => setTimeoutSec(e.target.value)}
            />
          </label>
          <label className="field">
            <span>Retries</span>
            <input
              type="number"
              min={0}
              value={retries}
              onChange={(e) => setRetries(e.target.value)}
            />
          </label>
        </div>
      </div>

      <div className="card">
        <h2>People</h2>
        <div className="kv-row" style={{ borderBottom: 0, paddingTop: 4 }}>
          <span>{user?.email ?? "Not signed in"}</span>
          <StatusBadge label={user?.role ?? "User"} />
        </div>
        <div className="toolbar" style={{ marginTop: 12 }}>
          <button
            type="button"
            className="btn-ghost"
            onClick={() => setNotice("Reviewer invitations are managed by your administrator.")}
          >
            Invite a reviewer
          </button>
          {user && (
            <button type="button" className="btn-ghost" onClick={logout}>
              Sign out
            </button>
          )}
        </div>
      </div>

      <div style={{ display: "flex", justifyContent: "flex-end" }}>
        <button type="submit" className="btn-primary">
          Save changes
        </button>
      </div>
    </form>
  );
}
