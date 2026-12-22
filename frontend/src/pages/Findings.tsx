import { useCallback, useEffect, useMemo, useState } from "react";
import { analyzeFinding, getFindingEvidence, listFindings } from "../api/findings";
import type { Finding, FindingAnalysis } from "../types";
import StatusBadge from "../components/common/StatusBadge";

const SEVERITIES = ["all", "critical", "high", "medium", "low", "informational"] as const;
type TriageColumn = "new" | "triaged" | "retest" | "false_positive";

const TRIAGE_STORAGE_KEY = "penturion_triage_status_v1";

function loadTriageMap(): Record<string, TriageColumn> {
  try {
    const raw = localStorage.getItem(TRIAGE_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, TriageColumn>) : {};
  } catch {
    return {};
  }
}

export default function Findings() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [triageMap, setTriageMap] = useState<Record<string, TriageColumn>>(loadTriageMap);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [evidenceData, setEvidenceData] = useState<Record<string, unknown> | null>(null);
  const [analysis, setAnalysis] = useState<FindingAnalysis | null>(null);
  const [analyzing, setAnalyzing] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const severity = severityFilter === "all" ? undefined : severityFilter;
      const list = await listFindings(undefined, severity);
      setFindings(list);
      setSelectedId((prev) => (prev && list.some((f) => f.id === prev) ? prev : list[0]?.id ?? null));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings.");
    } finally {
      setLoading(false);
    }
  }, [severityFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const selectedFinding = useMemo(
    () => findings.find((f) => f.id === selectedId) ?? null,
    [findings, selectedId],
  );

  useEffect(() => {
    if (!selectedFinding) {
      setEvidenceData(null);
      setAnalysis(null);
      return;
    }
    setAnalysis(null);
    setEvidenceData(selectedFinding.evidence ?? null);
    let cancelled = false;
    getFindingEvidence(selectedFinding.id)
      .then((data) => {
        if (!cancelled) setEvidenceData(data);
      })
      .catch(() => {
        /* keep inline evidence if endpoint unavailable */
      });
    return () => {
      cancelled = true;
    };
  }, [selectedFinding]);

  const updateTriage = (findingId: string, status: TriageColumn) => {
    setTriageMap((prev) => {
      const next = { ...prev, [findingId]: status };
      try {
        localStorage.setItem(TRIAGE_STORAGE_KEY, JSON.stringify(next));
      } catch {
        /* ignore storage quota errors */
      }
      return next;
    });
  };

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

  const columns = useMemo(() => {
    const cols: Record<"new" | "triaged" | "retest", Finding[]> = {
      new: [],
      triaged: [],
      retest: [],
    };
    for (const f of filteredFindings) {
      const col = triageMap[f.id] ?? "new";
      if (col === "false_positive") continue;
      cols[col].push(f);
    }
    return cols;
  }, [filteredFindings, triageMap]);

  const onAnalyze = async () => {
    if (!selectedFinding) return;
    setAnalyzing(true);
    setError(null);
    try {
      setAnalysis(await analyzeFinding(selectedFinding.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze finding.");
    } finally {
      setAnalyzing(false);
    }
  };

  const renderCard = (f: Finding) => {
    const isSelected = f.id === selectedId;
    const score =
      f.cvss_score !== null && f.cvss_score !== undefined
        ? `${f.severity} ${f.cvss_score.toFixed(1)}`
        : f.severity;
    return (
      <div
        key={f.id}
        draggable
        onDragStart={(e) => e.dataTransfer.setData("text/plain", f.id)}
        onClick={() => setSelectedId(f.id)}
        className={`kanban-card${isSelected ? " kanban-card-selected" : ""}`}
      >
        <div>
          <span className={`badge badge-${f.severity.toLowerCase()}`}>{score}</span>
        </div>
        <div style={{ fontWeight: 700, fontSize: "0.95rem", color: "var(--text)" }}>
          {f.title}
        </div>
        <div className="muted mono" style={{ fontSize: "0.78rem", overflow: "hidden", textOverflow: "ellipsis" }}>
          {f.scanner_name}
        </div>
        <div className="muted" style={{ fontSize: "0.76rem" }}>
          {f.created_at ? f.created_at.slice(0, 10) : "confirmed"}
        </div>
      </div>
    );
  };

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading triage board...</div>
      </div>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Triage board</h1>
        </div>
        <div className="page-actions">
          <input
            type="text"
            className="input-pill"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search title, URL, CWE"
            aria-label="Search findings"
            style={{ width: 210 }}
          />
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
            style={{ borderRadius: 9999 }}
          >
            {SEVERITIES.map((sev) => (
              <option key={sev} value={sev}>
                {sev === "all" ? "All severities" : sev.charAt(0).toUpperCase() + sev.slice(1)}
              </option>
            ))}
          </select>
        </div>
      </div>

      {error && <div className="error" role="alert">{error}</div>}

      <div className="findings-layout">
        <div className="kanban-grid">
          <div
            className="kanban-col"
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const id = e.dataTransfer.getData("text/plain");
              if (id) updateTriage(id, "new");
            }}
          >
            <h2 className="kanban-col-title">New</h2>
            {columns.new.map(renderCard)}
            {columns.new.length === 0 && (
              <div className="kanban-dropzone">No new findings.</div>
            )}
          </div>

          <div
            className="kanban-col"
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const id = e.dataTransfer.getData("text/plain");
              if (id) updateTriage(id, "triaged");
            }}
          >
            <h2 className="kanban-col-title">Triaged</h2>
            {columns.triaged.map(renderCard)}
            {columns.triaged.length === 0 && (
              <div className="kanban-dropzone">Mark a finding triaged to move it here.</div>
            )}
          </div>

          <div
            className="kanban-col"
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const id = e.dataTransfer.getData("text/plain");
              if (id) updateTriage(id, "retest");
            }}
          >
            <h2 className="kanban-col-title">Retest</h2>
            {columns.retest.map(renderCard)}
            <div className="kanban-dropzone">
              Drag a fixed finding here to verify it.
            </div>
          </div>
        </div>

        <div className="card">
          {!selectedFinding ? (
            <div className="empty" style={{ padding: "20px 0" }}>
              Select a finding to inspect evidence and remediation.
            </div>
          ) : (
            <>
              <div className="card-title-row" style={{ marginBottom: 10 }}>
                <h2 style={{ margin: 0 }}>{selectedFinding.title}</h2>
                <StatusBadge label={selectedFinding.severity} />
              </div>

              <div className="muted" style={{ fontSize: "0.82rem", marginBottom: 4 }}>
                Evidence
              </div>
              <pre className="evidence-box">
                {JSON.stringify(evidenceData ?? selectedFinding.evidence ?? {}, null, 2)}
              </pre>

              <div className="muted" style={{ fontSize: "0.82rem", marginBottom: 4 }}>
                Fix
              </div>
              <p style={{ margin: "0 0 18px", fontSize: "0.9rem", color: "var(--text)" }}>
                {selectedFinding.remediation || selectedFinding.description || "Review and remediate."}
              </p>

              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <button
                  type="button"
                  className="btn-primary btn-block"
                  onClick={() => updateTriage(selectedFinding.id, "triaged")}
                >
                  Mark triaged
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-block"
                  onClick={() => updateTriage(selectedFinding.id, "false_positive")}
                >
                  False positive
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-block btn-sm"
                  disabled={analyzing}
                  onClick={() => void onAnalyze()}
                >
                  {analyzing ? "Analyzing..." : "AI Risk Analysis"}
                </button>
              </div>

              {analysis && (
                <div style={{ marginTop: 18, paddingTop: 16, borderTop: "1px solid var(--line)" }}>
                  <div style={{ fontWeight: 600, fontSize: "0.9rem", marginBottom: 6 }}>
                    Priority: {analysis.priority}
                  </div>
                  <p className="muted" style={{ margin: "0 0 8px", fontSize: "0.84rem" }}>
                    {analysis.risk_summary}
                  </p>
                  <ul style={{ margin: 0, paddingLeft: 18, fontSize: "0.82rem", color: "var(--text-secondary)" }}>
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
