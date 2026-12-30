import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { getScanCoverage, listScans } from "../api/scans";
import { useAuth } from "../auth/AuthContext";
import ThemeToggle from "../components/common/ThemeToggle";
import StatusBadge from "../components/common/StatusBadge";
import type { CoverageHostCell, Scan, ScanCoverageResponse } from "../types";

const CELL_STYLE: Record<
  CoverageHostCell["status"],
  { symbol: string; bg: string; color: string; border: string; label: string }
> = {
  tested: {
    symbol: "●",
    bg: "var(--cov-success-bg)",
    color: "var(--cov-success)",
    border: "none",
    label: "Clear",
  },
  findings: {
    symbol: "!",
    bg: "var(--cov-findings-bg)",
    color: "var(--cov-findings-color)",
    border: "1px solid var(--cov-findings-border)",
    label: "Findings",
  },
  failed: {
    symbol: "✕",
    bg: "var(--cov-failed-bg)",
    color: "var(--cov-failed-color)",
    border: "2px solid var(--cov-failed-border)",
    label: "Failed",
  },
  skipped: {
    symbol: "–",
    bg: "var(--cov-skipped-bg)",
    color: "var(--cov-skipped-color)",
    border: "1px dashed var(--cov-skipped-border)",
    label: "Skipped",
  },
};

function formatCellText(cell: CoverageHostCell): string {
  switch (cell.status) {
    case "tested":
      return "Clear";
    case "findings":
      return cell.findings_count === 1
        ? "! 1 finding"
        : `! ${cell.findings_count} findings`;
    case "failed":
      return "✕ Failed";
    case "skipped":
      return "– Skipped";
  }
}

export default function CoverageMap() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const isReviewerOnly = user?.role === "reviewer";
  const [searchParams] = useSearchParams();
  const requestedScanId = searchParams.get("scan");

  const [scans, setScans] = useState<Scan[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [coverage, setCoverage] = useState<ScanCoverageResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [highlightGapsOnly, setHighlightGapsOnly] = useState(false);
  const [selectedCell, setSelectedCell] = useState<CoverageHostCell | null>(null);

  useEffect(() => {
    let cancelled = false;
    const loadScans = async () => {
      try {
        const list = await listScans();
        if (cancelled) return;
        setScans(list);
        const initial =
          (requestedScanId && list.some((s) => s.id === requestedScanId)
            ? requestedScanId
            : list[0]?.id) ?? null;
        setSelectedScanId(initial);
        if (!initial) setLoading(false);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load scans.");
          setLoading(false);
        }
      }
    };
    void loadScans();
    return () => {
      cancelled = true;
    };
  }, [requestedScanId]);

  useEffect(() => {
    if (!selectedScanId) return;
    let cancelled = false;
    const loadCoverage = async () => {
      setLoading(true);
      setError(null);
      try {
        const data = await getScanCoverage(selectedScanId);
        if (cancelled) return;
        setCoverage(data);
        const firstGap =
          data.cells.find((c) => c.status === "failed" || c.status === "skipped" || c.status === "findings") ??
          data.cells[0] ??
          null;
        setSelectedCell(firstGap);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load coverage map.");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void loadCoverage();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  const cellMap = useMemo(() => {
    const map = new Map<string, CoverageHostCell>();
    if (!coverage) return map;
    for (const c of coverage.cells) {
      map.set(`${c.agent_id}::${c.host}`, c);
    }
    return map;
  }, [coverage]);

  const agentRows = useMemo(() => {
    if (!coverage) return [];
    return coverage.agents.map((agentId) => {
      const cells = coverage.hosts.map((host) => cellMap.get(`${agentId}::${host}`) ?? null);
      const agentName = cells.find((c) => c?.agent_name)?.agent_name ?? agentId;
      const hasGap = cells.some((c) => c && (c.status === "failed" || c.status === "skipped"));
      return { agentId, agentName, cells, hasGap };
    });
  }, [coverage, cellMap]);

  const visibleRows = useMemo(() => {
    if (!highlightGapsOnly) return agentRows;
    return agentRows.filter((row) => row.hasGap);
  }, [agentRows, highlightGapsOnly]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Coverage map</h1>
          <p className="page-subtitle">
            {coverage
              ? `Scan ${coverage.scan_id.slice(0, 8)} · ${coverage.target} · Agents × hosts matrix`
              : "See which agents ran against every discovered host and where gaps remain."}
          </p>
        </div>
        <div className="page-actions">
          {scans.length > 0 && (
            <select
              value={selectedScanId ?? ""}
              onChange={(e) => setSelectedScanId(e.target.value)}
              aria-label="Select scan for coverage"
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id.slice(0, 8)} · {s.status} ({new Date(s.created_at).toLocaleDateString()})
                </option>
              ))}
            </select>
          )}
          <button
            type="button"
            className={highlightGapsOnly ? "btn-primary" : "btn-ghost"}
            onClick={() => setHighlightGapsOnly((v) => !v)}
          >
            Highlight gaps only
          </button>
          <ThemeToggle />
        </div>
      </div>

      {error && <div className="error" role="alert">{error}</div>}

      {loading ? (
        <div className="card"><div className="empty">Loading coverage matrix...</div></div>
      ) : !coverage ? (
        <div className="card"><div className="empty">Run a scan to inspect agent coverage.</div></div>
      ) : (
        <>
          <div className="grid3">
            <div className="kpi-card">
              <span className="kpi-label">Checks completed</span>
              <span className="kpi-value">{coverage.completed_pct}%</span>
              <div
                style={{
                  marginTop: 8,
                  height: 6,
                  borderRadius: 9999,
                  background: "var(--panel-subtle)",
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    width: `${Math.min(100, Math.max(0, coverage.completed_pct))}%`,
                    height: "100%",
                    background: "var(--cov-success)",
                  }}
                />
              </div>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Failed checks</span>
              <span className="kpi-value kpi-value-critical">{coverage.failed_count}</span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Skipped checks</span>
              <span className="kpi-value" style={{ color: "var(--muted)" }}>{coverage.skipped_count}</span>
            </div>
          </div>

          <div className="grid-2-1" style={{ marginTop: 16 }}>
            <div className="card">
              <div className="card-title-row">
                <h2>Agents &times; hosts</h2>
                <div className="toolbar" style={{ gap: 8 }}>
                  {(["tested", "findings", "failed", "skipped"] as const).map((st) => (
                    <span
                      key={st}
                      className="coverage-legend-pill"
                      style={{
                        background: CELL_STYLE[st].bg,
                        color: CELL_STYLE[st].color,
                        border: CELL_STYLE[st].border,
                      }}
                    >
                      {st === "tested" ? (
                        <>
                          <span className="coverage-dot" aria-hidden="true" />
                          Clear
                        </>
                      ) : (
                        `${CELL_STYLE[st].symbol} ${CELL_STYLE[st].label}`
                      )}
                    </span>
                  ))}
                </div>
              </div>

              {visibleRows.length === 0 ? (
                <div className="empty">No gaps detected for the selected scan.</div>
              ) : (
                <div className="table-wrap">
                  <table className="coverage-matrix">
                    <thead>
                      <tr>
                        <th>Agent</th>
                        {coverage.hosts.map((host) => (
                          <th key={host} className="mono">
                            {host}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {visibleRows.map((row) => (
                        <tr key={row.agentId}>
                          <td>
                            <span className="mono" style={{ fontWeight: 600, marginRight: 6 }}>{row.agentId}</span>
                            <span className="muted" style={{ fontSize: "0.82rem" }}>{row.agentName}</span>
                          </td>
                          {row.cells.map((cell, idx) => {
                            const host = coverage.hosts[idx];
                            if (!cell) {
                              return (
                                <td key={host}>
                                  <div
                                    className="coverage-cell-na"
                                    aria-label={`${row.agentId} on ${host}: Not applicable`}
                                  />
                                </td>
                              );
                            }
                            const st = CELL_STYLE[cell.status];
                            const isSelected =
                              selectedCell?.agent_id === cell.agent_id &&
                              selectedCell?.host === cell.host;
                            const dimmed =
                              highlightGapsOnly &&
                              cell.status !== "failed" &&
                              cell.status !== "skipped";
                            const labelText = formatCellText(cell);
                            return (
                              <td key={host}>
                                <button
                                  type="button"
                                  className={`coverage-cell-pill${isSelected ? " is-selected" : ""}`}
                                  onClick={() => setSelectedCell(cell)}
                                  title={`${cell.agent_id} on ${cell.host}: ${labelText}`}
                                  style={{
                                    background: st.bg,
                                    color: st.color,
                                    border: st.border,
                                    opacity: dimmed ? 0.3 : 1,
                                  }}
                                >
                                  {cell.status === "tested" && (
                                    <span className="coverage-dot" aria-hidden="true" />
                                  )}
                                  <span>{labelText}</span>
                                </button>
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <div className="card">
                <h2>Check details</h2>
                {selectedCell ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 10 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <strong>{selectedCell.agent_id} {selectedCell.agent_name}</strong>
                      <StatusBadge label={CELL_STYLE[selectedCell.status].label} />
                    </div>
                    <div className="muted mono" style={{ fontSize: "0.82rem" }}>
                      Host: {selectedCell.host}
                    </div>
                    <div style={{ fontSize: "0.85rem" }}>
                      Findings recorded: <strong>{selectedCell.findings_count}</strong>
                    </div>
                    {selectedCell.error_message && (
                      <div className="error" style={{ margin: 0 }}>
                        {selectedCell.error_message}
                      </div>
                    )}
                    <div className="toolbar" style={{ marginTop: 4 }}>
                      {isReviewerOnly ? (
                        <button
                          type="button"
                          className="btn-primary btn-sm"
                          onClick={() => navigate(`/scans?scan=${coverage.scan_id}`)}
                        >
                          Ask tester to retest
                        </button>
                      ) : (
                        <>
                          <button
                            type="button"
                            className="btn-primary btn-sm"
                            onClick={() => navigate(`/scans?scan=${coverage.scan_id}`)}
                          >
                            Retest this check
                          </button>
                          <button
                            type="button"
                            className="btn-ghost btn-sm"
                            onClick={() => navigate(`/scans?scan=${coverage.scan_id}`)}
                          >
                            Open agent
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="empty">Select any matrix cell to inspect status and errors.</div>
                )}
              </div>

              <div className="card">
                <h2>Not covered by any agent</h2>
                {coverage.not_covered.length === 0 ? (
                  <div className="empty" style={{ marginTop: 8 }}>
                    All discovered hosts and surfaces were evaluated.
                  </div>
                ) : (
                  <ul style={{ margin: "10px 0 0", paddingLeft: 18, display: "flex", flexDirection: "column", gap: 6, fontSize: "0.85rem" }}>
                    {coverage.not_covered.map((item) => (
                      <li key={item} className="muted">{item}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </>
  );
}
