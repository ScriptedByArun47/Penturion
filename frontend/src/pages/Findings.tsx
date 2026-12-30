import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  analyzeFinding,
  getFindingEvidence,
  listFindings,
  retestFinding,
  updateFinding,
} from "../api/findings";
import type { Finding, FindingAnalysis, FindingTriageStatus } from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

const SEVERITIES = ["all", "critical", "high", "medium", "low", "informational"] as const;

export default function Findings() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const requestedFindingId = searchParams.get("finding");
  const requestedScanId = searchParams.get("scan") ?? undefined;
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [evidenceState, setEvidenceState] = useState<{
    id: string;
    data: Record<string, unknown>;
  } | null>(null);
  const [analysisState, setAnalysisState] = useState<{
    id: string;
    data: FindingAnalysis;
  } | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [retestScanId, setRetestScanId] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const severity = severityFilter === "all" ? undefined : severityFilter;
    listFindings(requestedScanId, severity)
      .then((list) => {
        if (cancelled) return;
        setFindings(list);
        setSelectedId((prev) => {
          if (requestedFindingId && list.some((f) => f.id === requestedFindingId)) {
            return requestedFindingId;
          }
          return prev && list.some((f) => f.id === prev) ? prev : list[0]?.id ?? null;
        });
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load findings.");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [severityFilter, requestedScanId, requestedFindingId]);

  const selectedFinding = useMemo(
    () => findings.find((f) => f.id === selectedId) ?? null,
    [findings, selectedId],
  );

  useEffect(() => {
    if (!selectedFinding) return;
    let cancelled = false;
    const findingId = selectedFinding.id;
    getFindingEvidence(findingId)
      .then((data) => {
        if (!cancelled) setEvidenceState({ id: findingId, data });
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [selectedFinding]);

  const evidenceData =
    selectedFinding && evidenceState?.id === selectedFinding.id
      ? evidenceState.data
      : selectedFinding?.evidence ?? null;
  const analysis =
    selectedFinding && analysisState?.id === selectedFinding.id
      ? analysisState.data
      : null;

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return findings;
    return findings.filter(
      (f) =>
        f.title.toLowerCase().includes(q) ||
        f.scanner_name.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q),
    );
  }, [findings, search]);

  const onUpdateStatus = async (status: FindingTriageStatus) => {
    if (!selectedFinding) return;
    setUpdatingId(selectedFinding.id);
    setError(null);
    setNotice(null);
    setRetestScanId(null);
    try {
      const updated = await updateFinding(selectedFinding.id, { status });
      setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setNotice(`Finding marked as ${status.replace("_", " ")}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update finding.");
    } finally {
      setUpdatingId(null);
    }
  };

  const onRetest = async () => {
    if (!selectedFinding) return;
    setUpdatingId(selectedFinding.id);
    setError(null);
    setNotice(null);
    setRetestScanId(null);
    try {
      const res = await retestFinding(selectedFinding.id);
      setFindings((prev) => prev.map((f) => (f.id === res.finding.id ? res.finding : f)));
      setRetestScanId(res.retest_scan_id);
      setNotice(res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to schedule retest.");
    } finally {
      setUpdatingId(null);
    }
  };

  const onToggleReport = async () => {
    if (!selectedFinding) return;
    setUpdatingId(selectedFinding.id);
    setError(null);
    setNotice(null);
    try {
      const next = !selectedFinding.in_report;
      const updated = await updateFinding(selectedFinding.id, { in_report: next });
      setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setNotice(next ? "Added to report." : "Removed from report.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update report flag.");
    } finally {
      setUpdatingId(null);
    }
  };

  const onAnalyze = async () => {
    if (!selectedFinding) return;
    setAnalyzing(true);
    setError(null);
    try {
      const res = await analyzeFinding(selectedFinding.id);
      setAnalysisState({ id: selectedFinding.id, data: res });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze finding.");
    } finally {
      setAnalyzing(false);
    }
  };

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading findings...</div>
      </div>
    );
  }

  const criticalCount = findings.filter((f) => f.severity === "critical").length;
  const highCount = findings.filter((f) => f.severity === "high").length;
  const mediumCount = findings.filter((f) => f.severity === "medium").length;
  const lowCount = findings.filter((f) => f.severity === "low").length;
  const infoCount = findings.filter((f) => f.severity === "informational").length;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">All findings</h1>
        </div>
        <div className="page-actions">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search findings"
            aria-label="Search findings"
            style={{ width: 200 }}
          />
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
          >
            {SEVERITIES.map((sev) => (
              <option key={sev} value={sev}>
                {sev === "all" ? "All severities" : sev.charAt(0).toUpperCase() + sev.slice(1)}
              </option>
            ))}
          </select>
          <ThemeToggle />
          <button
            type="button"
            className="btn-primary"
            onClick={() => navigate("/reports")}
          >
            Open report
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

      {notice && (
        <div className="notice toolbar" role="status" style={{ justifyContent: "space-between" }}>
          <span>{notice}</span>
          {retestScanId && (
            <button
              type="button"
              className="btn-ghost btn-sm"
              onClick={() => navigate("/scans")}
            >
              View verification scan
            </button>
          )}
        </div>
      )}
      {error && <div className="error" role="alert">{error}</div>}

      <div className="grid-2-1">
        <div className="card">
          <h2>
            {filteredFindings.length} of {findings.length} findings
          </h2>
          {filteredFindings.length === 0 ? (
            <div className="empty">No findings match your filters.</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Agent</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.map((f) => (
                    <tr
                      key={f.id}
                      className={f.id === selectedId ? "row-selected" : undefined}
                      onClick={() => setSelectedId(f.id)}
                      style={{ cursor: "pointer" }}
                    >
                      <td><StatusBadge label={f.severity} /></td>
                      <td>
                        <span style={{ color: "var(--link-color)", fontWeight: 500 }}>
                          {f.title}
                        </span>
                      </td>
                      <td className="muted mono">{f.scanner_name}</td>
                      <td>
                        <StatusBadge label={(f.status ?? "new").replace("_", " ")} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          {!selectedFinding ? (
            <div className="empty">Select a finding to inspect evidence and triage it.</div>
          ) : (
            <>
              <div className="card-title-row">
                <h2>{selectedFinding.title}</h2>
                {selectedFinding.cvss_score !== null && selectedFinding.cvss_score !== undefined ? (
                  <StatusBadge label={`CVSS ${selectedFinding.cvss_score.toFixed(1)}`} />
                ) : (
                  <StatusBadge label={selectedFinding.severity} />
                )}
              </div>

              <div className="mono" style={{ marginBottom: 4 }}>
                {selectedFinding.scanner_name}
              </div>
              <div className="muted" style={{ marginBottom: 14 }}>
                {selectedFinding.cvss_vector ?? selectedFinding.description}
              </div>

              <div style={{ fontWeight: 600, fontSize: "0.86rem", marginBottom: 6 }}>
                Evidence
              </div>
              <pre className="code-box" style={{ margin: "0 0 14px" }}>
                {JSON.stringify(evidenceData ?? selectedFinding.evidence ?? {}, null, 2)}
              </pre>

              <div style={{ fontWeight: 600, fontSize: "0.86rem", marginBottom: 4 }}>
                Fix
              </div>
              <p className="muted" style={{ margin: "0 0 16px" }}>
                {selectedFinding.remediation || "Review and remediate according to best practices."}
              </p>

              <div className="toolbar">
                <button
                  type="button"
                  className="btn-primary"
                  disabled={updatingId === selectedFinding.id}
                  onClick={() => void onUpdateStatus("triaged")}
                >
                  Mark triaged
                </button>
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={updatingId === selectedFinding.id}
                  onClick={() => void onRetest()}
                >
                  Retest
                </button>
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={updatingId === selectedFinding.id}
                  onClick={() => void onToggleReport()}
                >
                  {selectedFinding.in_report ? "In report ✓" : "Add to report"}
                </button>
                <button
                  type="button"
                  className="btn-danger"
                  disabled={updatingId === selectedFinding.id}
                  onClick={() => void onUpdateStatus("false_positive")}
                >
                  False positive
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-sm"
                  disabled={analyzing}
                  onClick={() => void onAnalyze()}
                >
                  {analyzing ? "Analyzing..." : "Analyze"}
                </button>
              </div>

              {analysis && (
                <div style={{ marginTop: 16, paddingTop: 14, borderTop: "1px solid var(--line)" }}>
                  <div style={{ fontWeight: 600, marginBottom: 6 }}>
                    {analysis.priority} &mdash; Risk Analysis
                  </div>
                  <p className="muted" style={{ margin: "0 0 8px" }}>
                    {analysis.risk_summary}
                  </p>
                  <ul style={{ margin: 0, paddingLeft: 18, fontSize: "0.84rem" }}>
                    {analysis.remediation_steps.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}
