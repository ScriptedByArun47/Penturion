import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { getAdminDashboard } from "../../api/admin";
import StatusBadge from "../../components/common/StatusBadge";
import ThemeToggle from "../../components/common/ThemeToggle";
import type { AdminDashboard as AdminDashboardData } from "../../types";

export default function AdminDashboard() {
  const navigate = useNavigate();
  const [data, setData] = useState<AdminDashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await getAdminDashboard();
        if (!cancelled) setData(res);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load admin dashboard.");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div style={{ display: "grid", gap: 18 }}>
      <header className="page-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <h1 style={{ margin: 0 }}>Admin dashboard</h1>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            All scans, failures and access
          </p>
        </div>
        <ThemeToggle />
      </header>

      {error && <div className="error" role="alert">{error}</div>}

      {loading ? (
        <div className="card">
          <div className="empty">Loading admin dashboard...</div>
        </div>
      ) : data ? (
        <>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))",
              gap: 12,
            }}
          >
            <div className="card">
              <div className="muted" style={{ fontSize: "0.78rem" }}>Scans running</div>
              <div style={{ fontSize: "1.6rem", fontWeight: 700, marginTop: 4 }}>{data.scans_running}</div>
            </div>
            <div className="card">
              <div className="muted" style={{ fontSize: "0.78rem" }}>Completed</div>
              <div style={{ fontSize: "1.6rem", fontWeight: 700, marginTop: 4, color: "var(--accent, #9CBE83)" }}>
                {data.scans_completed}
              </div>
            </div>
            <div className="card">
              <div className="muted" style={{ fontSize: "0.78rem" }}>Failed scans</div>
              <div style={{ fontSize: "1.6rem", fontWeight: 700, marginTop: 4, color: "var(--high-color, #e07a7a)" }}>
                {data.scans_failed}
              </div>
            </div>
            <div className="card">
              <div className="muted" style={{ fontSize: "0.78rem" }}>Agent issues</div>
              <div style={{ fontSize: "1.6rem", fontWeight: 700, marginTop: 4, color: "var(--medium-color, #d99b52)" }}>
                {data.agent_issues}
              </div>
            </div>
            <div className="card">
              <div className="muted" style={{ fontSize: "0.78rem" }}>Active users</div>
              <div style={{ fontSize: "1.6rem", fontWeight: 700, marginTop: 4 }}>{data.active_users}</div>
            </div>
          </div>

          <section className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
              <h2 style={{ margin: 0, fontSize: "1rem" }}>All scans</h2>
              <span className="muted" style={{ fontSize: "0.78rem" }}>Every tester&apos;s scans</span>
            </div>
            {data.recent_scans.length === 0 ? (
              <div className="empty">No scans have been created yet.</div>
            ) : (
              <div style={{ overflowX: "auto" }}>
                <table className="table">
                  <thead>
                    <tr>
                      <th>Scan</th>
                      <th>Target</th>
                      <th>Started by</th>
                      <th>Status</th>
                      <th>Agents</th>
                      <th>Issues</th>
                      <th>Raw data</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recent_scans.map((scan) => (
                      <tr key={scan.id}>
                        <td style={{ fontFamily: "var(--font-mono, monospace)" }}>{scan.id.slice(0, 8)}</td>
                        <td>{scan.target_value}</td>
                        <td>{scan.requested_by_email}</td>
                        <td>
                          <StatusBadge label={scan.status} />
                        </td>
                        <td>
                          {scan.agents_completed} of {scan.agents_total}
                        </td>
                        <td>{scan.issues_count}</td>
                        <td>
                          <button
                            type="button"
                            className="btn-ghost btn-sm"
                            onClick={() => navigate(`/admin/inspector?scanId=${encodeURIComponent(scan.id)}`)}
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
              gap: 16,
            }}
          >
            <section className="card">
              <h2 style={{ margin: "0 0 12px", fontSize: "1rem" }}>Agent issues</h2>
              {data.issues.length === 0 ? (
                <div className="empty">No agent errors or retries recorded.</div>
              ) : (
                <div style={{ display: "grid", gap: 10 }}>
                  {data.issues.map((issue, idx) => (
                    <div
                      key={`${issue.scan_id}-${issue.agent_id}-${idx}`}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 12,
                        padding: "10px 12px",
                        borderRadius: 8,
                        border: "1px solid var(--border)",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                        <span className="pill">{issue.severity_label}</span>
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontWeight: 600, fontSize: "0.88rem" }}>
                            {issue.agent_id} {issue.agent_name} ·{" "}
                            <span className="muted" style={{ fontWeight: 400 }}>
                              scan {issue.scan_id.slice(0, 8)}
                            </span>
                          </div>
                          <div
                            className="muted"
                            style={{
                              fontSize: "0.8rem",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {issue.message}
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn-ghost btn-sm"
                        onClick={() =>
                          navigate(
                            `/admin/inspector?scanId=${encodeURIComponent(issue.scan_id)}&agentId=${encodeURIComponent(issue.agent_id)}&tab=errors`,
                          )
                        }
                      >
                        View raw
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <h2 style={{ margin: 0, fontSize: "1rem" }}>Admin access rules</h2>
              <div
                style={{
                  padding: "10px 12px",
                  borderRadius: 8,
                  border: "1px solid var(--border)",
                  fontSize: "0.86rem",
                }}
              >
                Secrets are redacted before data is saved
              </div>
              <div
                style={{
                  padding: "10px 12px",
                  borderRadius: 8,
                  border: "1px solid var(--border)",
                  fontSize: "0.86rem",
                }}
              >
                Every raw data view and export is logged
              </div>
              <div
                style={{
                  padding: "10px 12px",
                  borderRadius: 8,
                  border: "1px solid var(--border)",
                  fontSize: "0.86rem",
                }}
              >
                Raw data is deleted after 30 days
              </div>
              <div
                style={{
                  padding: "10px 12px",
                  borderRadius: 8,
                  border: "1px solid var(--border)",
                  fontSize: "0.86rem",
                }}
              >
                Admin cannot approve targets. That stays with the reviewer
              </div>
              <button
                type="button"
                className="btn-primary"
                style={{ marginTop: 4 }}
                onClick={() => navigate("/admin/audit-log")}
              >
                Open audit log
              </button>
            </section>
          </div>
        </>
      ) : null}
    </div>
  );
}
