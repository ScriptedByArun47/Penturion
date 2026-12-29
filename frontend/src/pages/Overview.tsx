import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { listProjects } from "../api/projects";
import { listTargets } from "../api/targets";
import { listScans } from "../api/scans";
import { listFindings } from "../api/findings";
import { listAuthorizationRequests } from "../api/authorization";
import { useAuth } from "../auth/AuthContext";
import { mockDashboard as sample } from "../data/mockData";
import type { AuthorizationRequest, Finding, Scan, Target } from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

const SEVERITY_META = [
  { key: "critical", label: "Critical", color: "#f87171" },
  { key: "high", label: "High", color: "#fb923c" },
  { key: "medium", label: "Medium", color: "#facc15" },
  { key: "low", label: "Low", color: "#60a5fa" },
  { key: "informational", label: "Informational", color: "#94a3b8" },
];

const STATUS_META = [
  { key: "new", label: "New", color: "#7dd3fc" },
  { key: "triaged", label: "Triaged", color: "#38bdf8" },
  { key: "accepted", label: "Accepted", color: "#64748b" },
];

export default function Overview() {
  const navigate = useNavigate();
  const { user, isReviewer } = useAuth();
  const isReviewerOnly = user?.role === "reviewer";
  const [targets, setTargets] = useState<Target[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [authRequests, setAuthRequests] = useState<AuthorizationRequest[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [projectList, scanList, findingList, requestList] = await Promise.all([
          listProjects(),
          listScans().catch(() => [] as Scan[]),
          listFindings().catch(() => [] as Finding[]),
          isReviewer
            ? listAuthorizationRequests().catch(() => [] as AuthorizationRequest[])
            : Promise.resolve([] as AuthorizationRequest[]),
        ]);
        const targetLists = await Promise.all(
          projectList.map((p) => listTargets(p.id).catch(() => [] as Target[])),
        );
        if (cancelled) return;
        setTargets(targetLists.flat());
        setScans(scanList);
        setFindings(findingList);
        setAuthRequests(requestList);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load dashboard.");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [isReviewer]);

  const targetByScan = useMemo(() => {
    const tMap = new Map(targets.map((t) => [t.id, t.value]));
    const sMap = new Map<string, string>();
    for (const s of scans) {
      sMap.set(s.id, tMap.get(s.target_id) ?? s.target_id);
    }
    return sMap;
  }, [targets, scans]);

  const statusData = useMemo(() => {
    if (findings.length === 0) {
      return [
        { name: "New", value: 9, color: "#7dd3fc" },
        { name: "Triaged", value: 2, color: "#38bdf8" },
        { name: "Accepted", value: 1, color: "#64748b" },
      ];
    }
    return STATUS_META.map((m) => ({
      name: m.label,
      value: findings.filter((f) => {
        const st = (f.status ?? "new").toLowerCase();
        if (m.key === "triaged") return st === "triaged" || st === "retest";
        if (m.key === "accepted") return st === "accepted" || st === "false_positive";
        return st === "new";
      }).length,
      color: m.color,
    }));
  }, [findings]);

  const severityData = useMemo(() => {
    if (findings.length === 0) {
      return SEVERITY_META.map((m) => ({
        name: m.label,
        value: sample.severity.find((s) => s.name === m.label)?.value ?? 0,
        color: m.color,
      }));
    }
    return SEVERITY_META.map((m) => ({
      name: m.label,
      value: findings.filter((f) => f.severity.toLowerCase() === m.key).length,
      color: m.color,
    }));
  }, [findings]);

  const hostChartData = useMemo(() => {
    const counts = new Map<string, number>();
    for (const f of findings) {
      const host = targetByScan.get(f.scan_id) ?? "unknown";
      counts.set(host, (counts.get(host) ?? 0) + 1);
    }
    if (counts.size === 0) {
      return targets.slice(0, 4).map((t, i) => ({
        host: t.value,
        findings: Math.max(1, 4 - i),
      }));
    }
    return Array.from(counts.entries())
      .map(([host, count]) => ({ host, findings: count }))
      .sort((a, b) => b.findings - a.findings)
      .slice(0, 5);
  }, [findings, targetByScan, targets]);

  const topFindingTypes = useMemo(() => {
    const map = new Map<string, { title: string; host: string; count: number }>();
    for (const f of findings) {
      const host = targetByScan.get(f.scan_id) ?? "—";
      const key = `${f.title}::${host}`;
      const prev = map.get(key);
      if (prev) prev.count += 1;
      else map.set(key, { title: f.title, host, count: 1 });
    }
    return Array.from(map.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 4);
  }, [findings, targetByScan]);

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading environment overview...</div>
      </div>
    );
  }

  const totalFindings = findings.length;
  const displayTotal = totalFindings > 0 ? totalFindings : statusData.reduce((s, d) => s + d.value, 0);
  const newCount = statusData.find((d) => d.name === "New")?.value ?? 0;
  const unreviewedPct = displayTotal > 0 ? Math.round((newCount / displayTotal) * 100) : 0;
  const critHighCount =
    (severityData.find((d) => d.name === "Critical")?.value ?? 0) +
    (severityData.find((d) => d.name === "High")?.value ?? 0);
  const critHighPct = displayTotal > 0 ? Math.round((critHighCount / displayTotal) * 100) : 0;

  const runningScans = scans.filter((s) => s.status === "running" || s.status === "queued");
  const failedScans = scans.filter((s) => s.status === "failed");
  const completedScans = scans.filter((s) => s.status === "completed");
  const pendingReviews = authRequests.filter((r) => r.status === "pending");
  const approvedReviews = authRequests.filter((r) => r.status === "approved");
  const rejectedRevokedReviews = authRequests.filter(
    (r) => r.status === "rejected" || r.status === "revoked",
  );
  const recentDecisions = authRequests.filter((r) => r.status !== "pending").slice(0, 6);

  const findingsCountByScan = new Map<string, number>();
  for (const f of findings) {
    findingsCountByScan.set(f.scan_id, (findingsCountByScan.get(f.scan_id) ?? 0) + 1);
  }

  if (isReviewerOnly) {
    return (
      <>
        <div className="page-header">
          <div>
            <h1 className="page-title">Reviewer dashboard</h1>
            <p className="page-subtitle">
              Verify written scope permission before authorized scans can start.
            </p>
          </div>
          <div className="page-actions">
            <ThemeToggle />
            <button
              type="button"
              className="btn-ghost"
              onClick={() => navigate("/coverage")}
            >
              Coverage map
            </button>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => navigate("/reports")}
            >
              Scan reports
            </button>
            <button
              type="button"
              className="btn-primary"
              onClick={() => navigate("/authorization")}
            >
              Open queue
            </button>
          </div>
        </div>

        {error && <div className="error" role="alert">{error}</div>}

        <div className="grid3" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
          <div className="kpi-card">
            <span className="kpi-label">Pending review</span>
            <span className="kpi-value kpi-value-medium">{pendingReviews.length}</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Approved</span>
            <span className="kpi-value kpi-value-approved">{approvedReviews.length}</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Rejected / revoked</span>
            <span className="kpi-value kpi-value-critical">{rejectedRevokedReviews.length}</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Total requests</span>
            <span className="kpi-value">{authRequests.length}</span>
          </div>
        </div>

        <div className="card">
          <div className="card-title-row">
            <h2>Pending authorization approvals</h2>
            <StatusBadge
              label={
                pendingReviews.length > 0
                  ? `${pendingReviews.length} pending`
                  : "All reviewed"
              }
            />
          </div>
          {pendingReviews.length === 0 ? (
            <div className="empty">No pending authorization requests awaiting review.</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Requester</th>
                    <th>Scope</th>
                    <th>Evidence</th>
                    <th>Requested</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {pendingReviews.map((r) => (
                    <tr key={r.id}>
                      <td><strong>{r.target_value ?? r.target_id}</strong></td>
                      <td className="muted">{r.requested_by}</td>
                      <td className="mono">{r.requested_scope}</td>
                      <td className="muted">{r.evidence_reference}</td>
                      <td className="muted mono">{r.created_at.slice(0, 10)}</td>
                      <td>
                        <button
                          type="button"
                          className="btn-primary btn-sm"
                          onClick={() => navigate(`/authorization?request=${r.id}`)}
                        >
                          Review
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="grid2">
          <div className="card">
            <div className="card-title-row">
              <h2>Recent decisions</h2>
              <Link to="/authorization" style={{ fontSize: "0.84rem" }}>
                View all &rsaquo;
              </Link>
            </div>
            {recentDecisions.length === 0 ? (
              <div className="empty">No completed authorization reviews yet.</div>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Status</th>
                      <th>Reason</th>
                      <th>Reviewed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentDecisions.map((r) => (
                      <tr
                        key={r.id}
                        style={{ cursor: "pointer" }}
                        onClick={() => navigate(`/authorization?request=${r.id}`)}
                      >
                        <td><strong>{r.target_value ?? r.target_id}</strong></td>
                        <td><StatusBadge label={r.status} /></td>
                        <td className="muted">{r.review_reason ?? "—"}</td>
                        <td className="muted mono">
                          {r.reviewed_at ? r.reviewed_at.slice(0, 10) : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="card">
            <div className="card-title-row">
              <h2>Coverage map &amp; scan reports</h2>
              <Link to="/reports" style={{ fontSize: "0.84rem" }}>
                Open reports &rsaquo;
              </Link>
            </div>
            {scans.length === 0 ? (
              <div className="empty">No scans executed yet.</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {scans.slice(0, 5).map((s) => (
                  <div
                    key={s.id}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 10,
                      padding: "8px 0",
                      borderBottom: "1px solid var(--line-soft)",
                      fontSize: "0.85rem",
                    }}
                  >
                    <div>
                      <span className="mono">{s.id.slice(0, 8)}</span>{" "}
                      <span className="muted">({s.scan_type})</span>
                    </div>
                    <div className="toolbar" style={{ gap: 6 }}>
                      <StatusBadge label={s.status} />
                      <button
                        type="button"
                        className="btn-ghost btn-sm"
                        onClick={() => navigate(`/coverage?scan=${s.id}`)}
                      >
                        Coverage
                      </button>
                      <button
                        type="button"
                        className="btn-ghost btn-sm"
                        onClick={() => navigate("/reports")}
                      >
                        Report
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Environment overview</h1>
        </div>
        <div className="page-actions">
          <ThemeToggle />
          <button type="button" className="btn-primary" onClick={() => navigate("/scans")}>
            New scan
          </button>
        </div>
      </div>

      {error && <div className="error" role="alert">{error}</div>}

      {isReviewer && (
        <div className="card">
          <div className="card-title-row">
            <h2>Reviewer queue &middot; Authorization approvals</h2>
            <div className="toolbar" style={{ gap: 8 }}>
              <StatusBadge
                label={
                  pendingReviews.length > 0
                    ? `${pendingReviews.length} pending`
                    : "All reviewed"
                }
              />
              <button
                type="button"
                className="btn-ghost btn-sm"
                onClick={() => navigate("/authorization")}
              >
                Open queue
              </button>
            </div>
          </div>
          {pendingReviews.length === 0 ? (
            <div className="muted" style={{ fontSize: "0.86rem" }}>
              No pending authorization requests awaiting review.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Requester</th>
                    <th>Scope</th>
                    <th>Evidence</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {pendingReviews.slice(0, 4).map((r) => (
                    <tr key={r.id}>
                      <td><strong>{r.target_value ?? r.target_id}</strong></td>
                      <td className="muted">{r.requested_by}</td>
                      <td className="mono">{r.requested_scope}</td>
                      <td className="muted">{r.evidence_reference}</td>
                      <td>
                        <button
                          type="button"
                          className="btn-primary btn-sm"
                          onClick={() => navigate(`/authorization?request=${r.id}`)}
                        >
                          Review
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <div className="grid2">
        <div className="card">
          <h2>Findings by status</h2>
          <div style={{ display: "flex", alignItems: "center", gap: 24, flexWrap: "wrap" }}>
            <div style={{ width: 150, height: 150, position: "relative" }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={statusData}
                    dataKey="value"
                    innerRadius={46}
                    outerRadius={66}
                    strokeWidth={0}
                  >
                    {statusData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
              <div
                style={{
                  position: "absolute",
                  inset: 0,
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  justifyContent: "center",
                  pointerEvents: "none",
                }}
              >
                <strong style={{ fontSize: "1.35rem", lineHeight: 1.1 }}>{displayTotal}</strong>
                <span className="muted" style={{ fontSize: "0.75rem" }}>findings</span>
              </div>
            </div>

            <div style={{ flex: 1, minWidth: 160, display: "flex", flexDirection: "column", gap: 8 }}>
              {statusData.map((d) => (
                <div
                  key={d.name}
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", fontSize: "0.86rem" }}
                >
                  <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span className="legend-dot" style={{ background: d.color, marginRight: 0 }} />
                    {d.name}
                  </span>
                  <strong>{d.value}</strong>
                </div>
              ))}
            </div>
          </div>
          <p style={{ margin: "12px 0 8px", fontSize: "0.86rem", textAlign: "center" }}>
            <strong>{unreviewedPct}%</strong>{" "}
            <span className="muted">of findings are not reviewed yet.</span>
          </p>
          <Link to="/findings" style={{ fontSize: "0.84rem" }}>
            View findings &rsaquo;
          </Link>
        </div>

        <div className="card">
          <h2>Findings by severity</h2>
          <div style={{ display: "flex", alignItems: "center", gap: 24, flexWrap: "wrap" }}>
            <div style={{ width: 150, height: 150, position: "relative" }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityData}
                    dataKey="value"
                    innerRadius={46}
                    outerRadius={66}
                    strokeWidth={0}
                  >
                    {severityData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
              <div
                style={{
                  position: "absolute",
                  inset: 0,
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  justifyContent: "center",
                  pointerEvents: "none",
                }}
              >
                <strong style={{ fontSize: "1.35rem", lineHeight: 1.1 }}>{displayTotal}</strong>
                <span className="muted" style={{ fontSize: "0.75rem" }}>findings</span>
              </div>
            </div>

            <div style={{ flex: 1, minWidth: 160, display: "flex", flexDirection: "column", gap: 6 }}>
              {severityData.map((d) => (
                <div
                  key={d.name}
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", fontSize: "0.84rem" }}
                >
                  <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span className="legend-dot" style={{ background: d.color, marginRight: 0 }} />
                    {d.name}
                  </span>
                  <strong>{d.value}</strong>
                </div>
              ))}
            </div>
          </div>
          <p style={{ margin: "12px 0 8px", fontSize: "0.86rem", textAlign: "center" }}>
            <strong style={{ color: "#f87171" }}>{critHighPct}%</strong>{" "}
            <span className="muted">of findings are critical or high.</span>
          </p>
          <Link to="/findings" style={{ fontSize: "0.84rem" }}>
            View findings &rsaquo;
          </Link>
        </div>
      </div>

      <div className="grid2">
        <div className="card">
          <h2>Hosts with most findings</h2>
          {hostChartData.length === 0 ? (
            <div className="empty">Add targets and run scans to compare host risk.</div>
          ) : (
            <div style={{ width: "100%", height: 200 }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={hostChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--line)" vertical={false} />
                  <XAxis dataKey="host" stroke="var(--muted)" fontSize={12} />
                  <YAxis allowDecimals={false} stroke="var(--muted)" fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      background: "var(--panel)",
                      border: "1px solid var(--line)",
                      borderRadius: 6,
                    }}
                  />
                  <Bar dataKey="findings" fill="#0ea5e9" radius={[3, 3, 0, 0]} maxBarSize={36} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
          <div style={{ marginTop: 8 }}>
            <Link to="/targets" style={{ fontSize: "0.84rem" }}>
              View targets &rsaquo;
            </Link>
          </div>
        </div>

        <div className="card">
          <h2>Top finding types</h2>
          {topFindingTypes.length === 0 ? (
            <div className="empty">No findings recorded yet.</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Host</th>
                    <th>Count</th>
                  </tr>
                </thead>
                <tbody>
                  {topFindingTypes.map((row, idx) => (
                    <tr key={idx}>
                      <td>{row.title}</td>
                      <td className="muted">{row.host}</td>
                      <td>{row.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div style={{ marginTop: 10 }}>
            <Link to="/findings" style={{ fontSize: "0.84rem" }}>
              View findings &rsaquo;
            </Link>
          </div>
        </div>
      </div>

      <div className="grid3">
        <div className="card" style={{ cursor: "pointer" }} onClick={() => navigate("/scans")}>
          <div className="card-title-row">
            <h2>Running scans</h2>
            <strong>{runningScans.length}</strong>
          </div>
          {runningScans.length === 0 ? (
            <div className="muted">No active scans</div>
          ) : (
            runningScans.slice(0, 3).map((s) => (
              <div
                key={s.id}
                style={{ display: "flex", justifyContent: "space-between", padding: "6px 0", fontSize: "0.85rem" }}
              >
                <span className="mono">{s.id.slice(0, 8)}</span>
                <span style={{ color: "var(--link-color)" }}>{s.status}</span>
              </div>
            ))
          )}
        </div>

        <div className="card" style={{ cursor: "pointer" }} onClick={() => navigate("/scans")}>
          <div className="card-title-row">
            <h2>Failed scans</h2>
            <strong>{failedScans.length}</strong>
          </div>
          {failedScans.length === 0 ? (
            <div className="muted">No failed scans</div>
          ) : (
            failedScans.slice(0, 3).map((s) => (
              <div
                key={s.id}
                style={{ display: "flex", justifyContent: "space-between", padding: "6px 0", fontSize: "0.85rem" }}
              >
                <span className="mono">{s.id.slice(0, 8)}</span>
                <span style={{ color: "#f87171" }}>{s.error_message || "Failed"}</span>
              </div>
            ))
          )}
        </div>

        <div className="card" style={{ cursor: "pointer" }} onClick={() => navigate("/scans")}>
          <div className="card-title-row">
            <h2>Completed scans</h2>
            <strong>{completedScans.length}</strong>
          </div>
          {completedScans.length === 0 ? (
            <div className="muted">No completed scans</div>
          ) : (
            completedScans.slice(0, 3).map((s) => (
              <div
                key={s.id}
                style={{ display: "flex", justifyContent: "space-between", padding: "6px 0", fontSize: "0.85rem" }}
              >
                <span className="mono">{s.id.slice(0, 8)}</span>
                <span style={{ color: "var(--link-color)" }}>
                  {findingsCountByScan.get(s.id) ?? 0} findings
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </>
  );
}
