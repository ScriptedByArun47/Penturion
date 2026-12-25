import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { downloadReport, listReports } from "../api/reports";
import { listFindings } from "../api/findings";
import type { Finding, Report } from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

export default function Reports() {
  const navigate = useNavigate();
  const [reports, setReports] = useState<Report[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [scanFindings, setScanFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [downloadingKey, setDownloadingKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [audience, setAudience] = useState("technical");
  const [includeSummary, setIncludeSummary] = useState(true);
  const [includeScope, setIncludeScope] = useState(true);
  const [includeEvidence, setIncludeEvidence] = useState(true);

  useEffect(() => {
    let cancelled = false;
    listReports()
      .then((list) => {
        if (cancelled) return;
        setReports(list);
        setSelectedScanId((prev) =>
          prev && list.some((r) => r.scan_id === prev) ? prev : list[0]?.scan_id ?? null,
        );
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load reports.");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!selectedScanId) return;
    let cancelled = false;
    listFindings(selectedScanId)
      .then((list) => {
        if (!cancelled) setScanFindings(list);
      })
      .catch(() => {
        if (!cancelled) setScanFindings([]);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  const selectedReport = useMemo(
    () => reports.find((r) => r.scan_id === selectedScanId) ?? null,
    [reports, selectedScanId],
  );

  const onDownload = async (scanId: string, format: "json" | "text" | "pdf") => {
    setDownloadingKey(`${scanId}-${format}`);
    setError(null);
    try {
      await downloadReport(scanId, format, {
        audience,
        include_summary: includeSummary,
        include_scope: includeScope,
        include_evidence: includeEvidence,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download report.");
    } finally {
      setDownloadingKey(null);
    }
  };

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading reports...</div>
      </div>
    );
  }

  const sev = selectedReport?.severity_counts ?? {};

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Reports</h1>
        </div>
        <div className="page-actions">
          <ThemeToggle />
        </div>
      </div>

      {error && <div className="error" role="alert">{error}</div>}

      <div className="card">
        <h2>Assessment reports</h2>
        {reports.length === 0 ? (
          <div className="empty">No scan reports available yet.</div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Name</th>
                  <th>Findings</th>
                  <th>Status</th>
                  <th>Download</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((r) => {
                  const failed = r.scan_status === "failed";
                  return (
                    <tr
                      key={r.scan_id}
                      className={r.scan_id === selectedScanId ? "row-selected" : undefined}
                      onClick={() => setSelectedScanId(r.scan_id)}
                      style={{ cursor: "pointer" }}
                    >
                      <td className="mono">{r.scan_id.slice(0, 8)}</td>
                      <td>{r.name}</td>
                      <td>{r.findings_count}</td>
                      <td>
                        <StatusBadge label={failed ? "Scan failed" : "Ready"} />
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        {failed ? (
                          <button
                            type="button"
                            className="btn-ghost btn-sm"
                            onClick={() => navigate("/scans")}
                          >
                            Run again
                          </button>
                        ) : (
                          <div className="toolbar" style={{ gap: 6 }}>
                            <button
                              type="button"
                              className="btn-primary btn-sm"
                              disabled={downloadingKey !== null}
                              onClick={() => void onDownload(r.scan_id, "pdf")}
                            >
                              PDF
                            </button>
                            <button
                              type="button"
                              className="btn-ghost btn-sm"
                              disabled={downloadingKey !== null}
                              onClick={() => void onDownload(r.scan_id, "json")}
                            >
                              JSON
                            </button>
                            <button
                              type="button"
                              className="btn-ghost btn-sm"
                              disabled={downloadingKey !== null}
                              onClick={() => void onDownload(r.scan_id, "text")}
                            >
                              TXT
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="grid-1-2">
        <div className="card">
          <h2>Report builder</h2>
          <select
            value={audience}
            onChange={(e) => setAudience(e.target.value)}
            aria-label="Report audience"
            style={{ width: "100%", marginBottom: 8 }}
          >
            <option value="technical">Technical team</option>
            <option value="executive">Executive summary</option>
            <option value="compliance">Compliance &amp; audit</option>
          </select>

          <div className="check-list">
            <label className="check-item">
              <input
                type="checkbox"
                checked={includeSummary}
                onChange={(e) => setIncludeSummary(e.target.checked)}
              />
              <span>Executive summary</span>
            </label>
            <label className="check-item">
              <input
                type="checkbox"
                checked={includeScope}
                onChange={(e) => setIncludeScope(e.target.checked)}
              />
              <span>Scope and permission</span>
            </label>
            <label className="check-item">
              <input
                type="checkbox"
                checked={includeEvidence}
                onChange={(e) => setIncludeEvidence(e.target.checked)}
              />
              <span>Evidence and fixes</span>
            </label>
          </div>

          <button
            type="button"
            className="btn-primary btn-block"
            disabled={!selectedReport || downloadingKey !== null}
            onClick={() => selectedReport && void onDownload(selectedReport.scan_id, "pdf")}
          >
            {downloadingKey ? "Generating..." : "Generate report"}
          </button>
        </div>

        <div className="card">
          <h2>Preview</h2>
          {!selectedReport ? (
            <div className="empty">Select a scan above to preview its report.</div>
          ) : (
            <>
              <h3 style={{ fontSize: "1.3rem", margin: "0 0 4px" }}>
                Web security assessment
              </h3>
              <p className="muted" style={{ margin: "0 0 18px" }}>
                {selectedReport.project} &middot; {selectedReport.target} &middot; Audience:{" "}
                {audience}
              </p>

              {includeSummary && (
                <div style={{ marginBottom: 18 }}>
                  <div style={{ fontWeight: 600, marginBottom: 4 }}>Executive summary</div>
                  <p className="muted" style={{ margin: 0 }}>
                    {selectedReport.findings_count} findings are open: {sev.critical ?? 0} critical,{" "}
                    {sev.high ?? 0} high, {sev.medium ?? 0} medium, {sev.low ?? 0} low and{" "}
                    {sev.informational ?? 0} informational.
                  </p>
                </div>
              )}

              {includeScope && (
                <div style={{ marginBottom: 18 }}>
                  <div style={{ fontWeight: 600, marginBottom: 4 }}>Scope</div>
                  <p className="mono muted" style={{ margin: 0 }}>
                    {selectedReport.target}
                  </p>
                </div>
              )}

              {includeEvidence && (
                <div>
                  <div style={{ fontWeight: 600, marginBottom: 8 }}>Top findings</div>
                  {scanFindings.length === 0 ? (
                    <p className="muted" style={{ margin: 0 }}>
                      No findings recorded for this scan.
                    </p>
                  ) : (
                    scanFindings.slice(0, 5).map((f) => (
                      <div
                        key={f.id}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          padding: "10px 0",
                          borderBottom: "1px solid var(--line-soft)",
                          fontSize: "0.88rem",
                        }}
                      >
                        <span>{f.title}</span>
                        <StatusBadge label={f.severity} />
                      </div>
                    ))
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}
