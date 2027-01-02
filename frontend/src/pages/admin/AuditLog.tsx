import { useEffect, useState } from "react";
import { listAdminAuditLogs } from "../../api/admin";
import ThemeToggle from "../../components/common/ThemeToggle";
import type { AdminAuditLogItem } from "../../types";

const ACTION_FILTERS = [
  { key: "all", label: "All" },
  { key: "raw_view", label: "Raw view" },
  { key: "export", label: "Export" },
  { key: "role_change", label: "Role change" },
  { key: "approval", label: "Approval" },
  { key: "sign_in", label: "Sign in" },
] as const;

const ACTION_LABELS: Record<string, string> = {
  raw_view: "Raw view",
  export: "Export",
  role_change: "Role change",
  approval: "Approval",
  sign_in: "Sign in",
};

export default function AuditLog() {
  const [entries, setEntries] = useState<AdminAuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [actionFilter, setActionFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    (async () => {
      try {
        const res = await listAdminAuditLogs({
          action: actionFilter,
          q: searchQuery,
          page: 1,
          pageSize: 100,
        });
        if (!cancelled) {
          setEntries(res.items);
          setTotal(res.total);
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load audit log.");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [actionFilter, searchQuery]);

  return (
    <div style={{ display: "grid", gap: 18 }}>
      <header className="page-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <h1 style={{ margin: 0 }}>Audit log</h1>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            Raw data views, exports, approvals and role changes
          </p>
        </div>
        <ThemeToggle />
      </header>

      {error && <div className="error" role="alert">{error}</div>}

      <section className="card" style={{ display: "grid", gap: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {ACTION_FILTERS.map((f) => (
              <button
                key={f.key}
                type="button"
                className={actionFilter === f.key ? "btn-primary btn-sm" : "btn-ghost btn-sm"}
                onClick={() => setActionFilter(f.key)}
              >
                {f.label}
              </button>
            ))}
          </div>
          <input
            type="search"
            placeholder="Search user or item"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            style={{ minWidth: 220 }}
          />
        </div>

        {loading ? (
          <div className="empty">Loading audit log...</div>
        ) : entries.length === 0 ? (
          <div className="empty">No audit log entries match the current filter.</div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>User</th>
                  <th>Action</th>
                  <th>Item</th>
                  <th>IP address</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={entry.id}>
                    <td className="muted">
                      {new Date(entry.created_at).toLocaleString()}
                    </td>
                    <td>{entry.user_email}</td>
                    <td>
                      <span className="pill">{ACTION_LABELS[entry.action] ?? entry.action}</span>
                    </td>
                    <td>{entry.target_item}</td>
                    <td className="muted" style={{ fontFamily: "var(--font-mono, monospace)" }}>
                      {entry.ip_address ?? "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="muted" style={{ fontSize: "0.78rem" }}>
          {total} entries · Entries cannot be edited or deleted from this screen.
        </div>
      </section>
    </div>
  );
}
