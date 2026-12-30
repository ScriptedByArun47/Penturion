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
import { listAuthorizationRequests, reviewAuthorizationRequest } from "../api/authorization";
import { useAuth } from "../auth/AuthContext";
import { mockDashboard as sample } from "../data/mockData";
import type { AuthorizationRequest, Finding, Scan, Target } from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

const SEVERITY_META = [
  { key: "critical", label: "Critical", color: "var(--critical-color)" },
  { key: "high", label: "High", color: "var(--high-color)" },
  { key: "medium", label: "Medium", color: "var(--medium-color)" },
  { key: "low", label: "Low", color: "var(--info-color)" },
  { key: "informational", label: "Informational", color: "#94a3b8" },
];

const STATUS_META = [
  { key: "new", label: "New", color: "#9CBE83" },
  { key: "triaged", label: "Triaged", color: "#6f967d" },
  { key: "accepted", label: "Accepted", color: "#496656" },
];

export default function Overview() {
  const navigate = useNavigate();
  const { user, isReviewer } = useAuth();
  const isReviewerOnly = user?.role === "reviewer";
  const [targets, setTargets] = useState<Target[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [authRequests, setAuthRequests] = useState<AuthorizationRequest[]>([]);
  const [selectedReviewId, setSelectedReviewId] = useState<string | null>(null);
  const [checkSigned, setCheckSigned] = useState(false);
  const [checkScope, setCheckScope] = useState(false);
  const [checkWindow, setCheckWindow] = useState(false);
  const [reviewReason, setReviewReason] = useState("");
  const [reviewing, setReviewing] = useState(false);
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
        { name: "New", value: 9, color: "#9CBE83" },
        { name: "Triaged", value: 2, color: "#6f967d" },
        { name: "Accepted", value: 1, color: "#496656" },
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
  const completedScans = scans.filter((s) => s.status === "completed");
  const pendingReviews = authRequests.filter((r) => r.status === "pending");
  const approvedReviews = authRequests.filter((r) => r.status === "approved");

  const findingsCountByScan = new Map<string, number>();
  for (const f of findings) {
    findingsCountByScan.set(f.scan_id, (findingsCountByScan.get(f.scan_id) ?? 0) + 1);
  }

  const criticalCount = severityData.find((d) => d.name === "Critical")?.value ?? 0;
  const highCount = severityData.find((d) => d.name === "High")?.value ?? 0;
  const mediumCount = severityData.find((d) => d.name === "Medium")?.value ?? 0;
  const lowCount = severityData.find((d) => d.name === "Low")?.value ?? 0;
  const infoCount = severityData.find((d) => d.name === "Informational")?.value ?? 0;
  const openFindingsCount = findings.filter(
    (f) => (f.status ?? "new") !== "accepted" && (f.status ?? "new") !== "false_positive",
  ).length;
  const needsAttention = findings
    .filter((f) => f.severity === "critical" || f.severity === "high")
    .slice(0, 4);
  const completedPct =
    scans.length > 0 ? Math.round((completedScans.length / scans.length) * 100) : 88;
  const latestScan = scans[0] ?? null;
  const activeReviewRequest =
    authRequests.find((r) => r.id === selectedReviewId) ??
    pendingReviews[0] ??
    authRequests[0] ??
    null;

  const onQuickReview = async (status: "approved" | "rejected") => {
    if (!activeReviewRequest) return;
    if (!reviewReason.trim()) {
      setError("Review reason is required.");
      return;
    }
    setReviewing(true);
    setError(null);
    try {
      const updated = await reviewAuthorizationRequest(activeReviewRequest.id, {
        status,
        review_reason: reviewReason.trim(),
        validity_days: 90,
      });
      setAuthRequests((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      setReviewReason("");
      setCheckSigned(false);
      setCheckScope(false);
      setCheckWindow(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit review.");
    } finally {
      setReviewing(false);
    }
  };

  if (isReviewerOnly) {
    return (
      <>
        <div className="page-header">
          <div>
            <h1 className="page-title">Reviewer dashboard</h1>
            <p className="page-subtitle">
              Approve targets before anyone can scan them
            </p>
          </div>
          <div className="page-actions">
            <ThemeToggle />
          </div>
        </div>

        {error && <div className="error" role="alert">{error}</div>}

        <div className="grid3" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
          <div className="kpi-card">
            <span className="kpi-value">{pendingReviews.length}</span>
            <span className="kpi-label">Targets waiting for you</span>
          </div>
          <div className="kpi-card kpi-card-approved">
            <span className="kpi-value kpi-value-approved">{approvedReviews.length}</span>
            <span className="kpi-label">Approved targets</span>
          </div>
          <div className="kpi-card kpi-card-info">
            <span className="kpi-value kpi-value-info">{completedScans.length}</span>
            <span className="kpi-label">Report to sign off</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-value">48</span>
            <span className="kpi-label">Days to next expiry</span>
          </div>
        </div>

        <div className="grid-2-1">
          <div className="card">
            <div className="card-title-row">
              <h2>Targets and decisions</h2>
              <Link to="/authorization" style={{ fontSize: "0.84rem" }}>
                Open queue &rsaquo;
              </Link>
            </div>
            {authRequests.length === 0 ? (
              <div className="empty">No authorization requests yet.</div>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Requested by</th>
                      <th>Requested</th>
                      <th>Evidence</th>
                      <th>Status</th>
                      <th>Review</th>
                    </tr>
                  </thead>
                  <tbody>
                    {authRequests.slice(0, 6).map((r) => (
                      <tr
                        key={r.id}
                        className={activeReviewRequest?.id === r.id ? "row-selected" : undefined}
                        onClick={() => setSelectedReviewId(r.id)}
                        style={{ cursor: "pointer" }}
                      >
                        <td><strong>{r.target_value ?? r.target_id}</strong></td>
                        <td className="muted">{r.requested_by}</td>
                        <td className="muted mono">{r.created_at.slice(0, 10)}</td>
                        <td className="muted">{r.evidence_reference}</td>
                        <td><StatusBadge label={r.status} /></td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="btn-ghost btn-sm"
                            onClick={() => navigate(`/authorization?request=${r.id}`)}
                          >
                            Open
                          </button>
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
              <h2>{activeReviewRequest?.target_value ?? activeReviewRequest?.target_id ?? "Review queue"}</h2>
              <StatusBadge label={activeReviewRequest?.status ?? "Pending"} />
            </div>
            {!activeReviewRequest ? (
              <div className="empty">No authorization requests available.</div>
            ) : (
              <>
                <div className="muted" style={{ fontSize: "0.84rem", marginBottom: 4 }}>
                  Scope: {activeReviewRequest.requested_scope}
                </div>
                <div className="muted" style={{ fontSize: "0.84rem", marginBottom: 12 }}>
                  Evidence: {activeReviewRequest.evidence_reference}
                </div>
                {activeReviewRequest.status === "pending" ? (
                  <>
                    <div className="check-list">
                      <label className="check-item">
                        <input
                          type="checkbox"
                          checked={checkSigned}
                          onChange={(e) => setCheckSigned(e.target.checked)}
                        />
                        <span>Signed permission from the owner</span>
                      </label>
                      <label className="check-item">
                        <input
                          type="checkbox"
                          checked={checkScope}
                          onChange={(e) => setCheckScope(e.target.checked)}
                        />
                        <span>Scope matches the document</span>
                      </label>
                      <label className="check-item">
                        <input
                          type="checkbox"
                          checked={checkWindow}
                          onChange={(e) => setCheckWindow(e.target.checked)}
                        />
                        <span>Testing window and contact recorded</span>
                      </label>
                    </div>
                    <input
                      type="text"
                      value={reviewReason}
                      onChange={(e) => setReviewReason(e.target.value)}
                      placeholder="Review reason (required)"
                      style={{ width: "100%", marginBottom: 12 }}
                    />
                    <div className="toolbar" style={{ gap: 8 }}>
                      <button
                        type="button"
                        className="btn-primary btn-sm"
                        disabled={reviewing}
                        onClick={() => void onQuickReview("approved")}
                      >
                        Approve for scanning
                      </button>
                      <button
                        type="button"
                        className="btn-danger btn-sm"
                        disabled={reviewing}
                        onClick={() => void onQuickReview("rejected")}
                      >
                        Reject
                      </button>
                    </div>
                  </>
                ) : (
                  <p className="muted" style={{ margin: 0 }}>
                    {activeReviewRequest.review_reason
                      ? `Decision note: ${activeReviewRequest.review_reason}`
                      : "Authorization decision recorded."}
                  </p>
                )}
              </>
            )}
          </div>
        </div>

        <div className="card">
          <div className="card-title-row">
            <h2>
              Latest scan{latestScan ? ` · ${targetByScan.get(latestScan.id) ?? latestScan.target_id} · ${latestScan.id.slice(0, 8)}` : ""}
            </h2>
            <div className="toolbar" style={{ gap: 8 }}>
              <button
                type="button"
                className="btn-ghost btn-sm"
                onClick={() => navigate("/coverage")}
              >
                Coverage map
              </button>
              <button
                type="button"
                className="btn-primary btn-sm"
                onClick={() => navigate("/reports")}
              >
                Review report
              </button>
            </div>
          </div>
          <div className="grid5">
            <div className="kpi-card kpi-card-critical">
              <span className="kpi-value kpi-value-critical">{criticalCount}</span>
              <span className="kpi-label">Critical</span>
            </div>
            <div className="kpi-card kpi-card-high">
              <span className="kpi-value kpi-value-high">{highCount}</span>
              <span className="kpi-label">High</span>
            </div>
            <div className="kpi-card kpi-card-medium">
              <span className="kpi-value kpi-value-medium">{mediumCount}</span>
              <span className="kpi-label">Medium</span>
            </div>
            <div className="kpi-card kpi-card-info">
              <span className="kpi-value kpi-value-info">{lowCount}</span>
              <span className="kpi-label">Low</span>
            </div>
            <div className="kpi-card">
              <span className="kpi-value">{infoCount}</span>
              <span className="kpi-label">Info</span>
            </div>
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
          <p className="page-subtitle">
            {latestScan
              ? `Last scan ${latestScan.created_at.slice(0, 10)}`
              : "Overview of targets, findings and recent scans"}
          </p>
        </div>
        <div className="page-actions">
          <ThemeToggle />
          <button type="button" className="btn-primary" onClick={() => navigate("/scans")}>
            New scan
          </button>
        </div>
      </div>

      {error && <div className="error" role="alert">{error}</div>}

      <div className="grid5">
        <div className="kpi-card kpi-card-critical">
          <span className="kpi-value kpi-value-critical">{criticalCount}</span>
          <span className="kpi-label">Critical findings</span>
        </div>
        <div className="kpi-card kpi-card-high">
          <span className="kpi-value kpi-value-high">{highCount}</span>
          <span className="kpi-label">High findings</span>
        </div>
        <div className="kpi-card kpi-card-info">
          <span className="kpi-value kpi-value-info">{openFindingsCount || displayTotal}</span>
          <span className="kpi-label">Open findings</span>
        </div>
        <div className="kpi-card kpi-card-approved">
          <span className="kpi-value kpi-value-approved">{completedPct}%</span>
          <span className="kpi-label">Checks completed</span>
        </div>
        <div className="kpi-card kpi-card-medium">
          <span className="kpi-value kpi-value-medium">{pendingReviews.length}</span>
          <span className="kpi-label">Approval waiting</span>
        </div>
      </div>

      <div className="card">
        <div className="card-title-row">
          <h2>Needs attention</h2>
          <Link to="/findings" style={{ fontSize: "0.84rem" }}>
            View all findings &rsaquo;
          </Link>
        </div>
        {needsAttention.length === 0 ? (
          <div className="muted" style={{ fontSize: "0.86rem" }}>
            No critical or high findings requiring immediate attention.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Host</th>
                  <th>Found by</th>
                </tr>
              </thead>
              <tbody>
                {needsAttention.map((f) => (
                  <tr
                    key={f.id}
                    style={{ cursor: "pointer" }}
                    onClick={() => navigate("/findings")}
                  >
                    <td><StatusBadge label={f.severity} /></td>
                    <td><strong>{f.title}</strong></td>
                    <td className="muted">{targetByScan.get(f.scan_id) ?? "—"}</td>
                    <td className="muted">{f.scanner_name ?? "Scanner"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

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
                  <Bar dataKey="findings" fill="#749c87" radius={[3, 3, 0, 0]} maxBarSize={36} />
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

      <div className="card">
        <div className="card-title-row">
          <h2>Recent scans</h2>
          <Link to="/scans" style={{ fontSize: "0.84rem" }}>
            History and compare &rsaquo;
          </Link>
        </div>
        {scans.length === 0 ? (
          <div className="empty">No scans executed yet.</div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Result</th>
                  <th>Open</th>
                </tr>
              </thead>
              <tbody>
                {scans.slice(0, 5).map((s) => {
                  const targetName = targetByScan.get(s.id) ?? s.target_id;
                  const count = findingsCountByScan.get(s.id) ?? 0;
                  const actionLabel =
                    s.status === "running" || s.status === "queued"
                      ? "Watch"
                      : s.status === "failed"
                        ? "Retry"
                        : "Report";
                  return (
                    <tr key={s.id}>
                      <td className="mono">{s.id.slice(0, 8)}</td>
                      <td>{targetName}</td>
                      <td><StatusBadge label={s.status} /></td>
                      <td className="muted">
                        {s.status === "failed"
                          ? s.error_message || "Failed"
                          : s.status === "running"
                            ? `${runningScans.length} running`
                            : `${count} findings`}
                      </td>
                      <td>
                        <Link
                          to={s.status === "completed" ? "/reports" : `/scans?scan=${s.id}`}
                          style={{ fontSize: "0.84rem" }}
                        >
                          {actionLabel}
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
