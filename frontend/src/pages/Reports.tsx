import { useCallback, useEffect, useMemo, useState } from "react";
import { downloadReport, listReports } from "../api/reports";
import { listFindings } from "../api/findings";
import type { Finding, Report } from "../types";
import StatusBadge from "../components/common/StatusBadge";

export default function Reports() {
  const [reports, setReports] = useState<Report[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [scanFindings, setScanFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [downloadingFormat, setDownloadingFormat] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [includeSummary, setIncludeSummary] = useState(true);
  const [includeScope, setIncludeScope] = useState(true);
  const [includeEvidence, setIncludeEvidence] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await listReports();
      setReports(list);
      setSelectedScanId((prev) =>
        prev && list.some((r) => r.scan_id === prev) ? prev : list[0]?.scan_id ?? null,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load reports.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!selectedScanId) {
      setScanFindings([]);
      return;
    }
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

  const onDownload = async (format: "json" | "text" | "pdf") => {
    if (!selectedReport) return;
    setDownloadingFormat(format);
    setError(null);
    try {
      await downloadReport(selectedReport.scan_id, format);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download report.");
    } finally {
      setDownloadingFormat(null);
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
      </div>

      {error && <div className="error" role="alert">{error}</div>}

      <div className="grid-1-2">
        <div className="card">
          <h2>Scans</h2>
          {reports.length === 0 ? (
            <div className="empty" style={{ padding: "12px 0" }}>
              No scan reports available yet.
            </div>
          ) : (
            <div className="list-rows" style={{ marginBottom: 16 }}>
              {reports.map((r) => {
                const isSelected = r.scan_id === selectedScanId;
                const badgeLabel =
                  r.scan_status === "completed"
                    ? "Ready"
                    : r.scan_status === "failed"
                      ? "Failed"
                      : r.scan_status;
                return (
                  <div
                    key={r.scan_id}
                    className="list-row"
                    onClick={() => setSelectedScanId(r.scan_id)}
                    style={{
                      cursor: "pointer",
                      padding: "10px 8px",
                      borderRadius: 8,
                      background: isSelected ? "var(--panel-subtle)" : "transparent",
                    }}
                  >
                    <span className="mono" style={{ fontWeight: isSelected ? 600 : 400 }}>
                      {r.scan_id.slice(0, 8)}
                    </span>
                    <StatusBadge label={badgeLabel} />
                  </div>
                );
              })}
            </div>
          )}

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

          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <button
              type="button"
              className="btn-primary btn-block"
              disabled={!selectedReport || downloadingFormat !== null}
              onClick={() => void onDownload("pdf")}
            >
              {downloadingFormat === "pdf" ? "Generating PDF..." : "Download PDF"}
            </button>
            <div className="toolbar" style={{ gap: 10 }}>
              <button
                type="button"
                className="btn-ghost"
                disabled={!selectedReport || downloadingFormat !== null}
                onClick={() => void onDownload("json")}
              >
                JSON
              </button>
              <button
                type="button"
                className="btn-ghost"
                disabled={!selectedReport || downloadingFormat !== null}
                onClick={() => void onDownload("text")}
              >
                TXT
              </button>
            </div>
          </div>
        </div>

        <div className="card" style={{ padding: "28px 32px" }}>
          {!selectedReport ? (
            <div className="empty">Select a scan to preview its assessment report.</div>
          ) : (
            <>
              <div className="muted" style={{ fontSize: "0.8rem", marginBottom: 8 }}>
                Preview · page 1
              </div>
              <h2 style={{ fontSize: "1.6rem", fontWeight: 700, marginBottom: 6 }}>
                Web security assessment
              </h2>
              <p className="muted" style={{ margin: "0 0 24px" }}>
                {selectedReport.project} · {selectedReport.target} ·{" "}
                {selectedReport.generated ? selectedReport.generated.slice(0, 10) : "Pending"}
              </p>

              {includeSummary && (
                <div style={{ marginBottom: 24 }}>
                  <h3 style={{ fontSize: "1rem", fontWeight: 700, margin: "0 0 8px" }}>
                    Executive summary
                  </h3>
                  <p style={{ margin: 0, color: "var(--text-secondary)", fontSize: "0.92rem" }}>
                    {selectedReport.findings_count} findings are open:{" "}
                    {sev.critical ?? 0} critical, {sev.high ?? 0} high,{" "}
                    {sev.medium ?? 0} medium, {sev.low ?? 0} low and{" "}
                    {sev.informational ?? 0} informational.
                  </p>
                </div>
              )}

              {includeScope && (
                <div style={{ marginBottom: 24 }}>
                  <h3 style={{ fontSize: "1rem", fontWeight: 700, margin: "0 0 8px" }}>
                    Scope
                  </h3>
                  <p className="mono" style={{ margin: 0, color: "var(--text-secondary)" }}>
                    {selectedReport.target} and authorized scope.
                  </p>
                </div>
              )}

              {includeEvidence && (
                <div>
                  <h3 style={{ fontSize: "1rem", fontWeight: 700, margin: "0 0 10px" }}>
                    Top findings
                  </h3>
                  {scanFindings.length === 0 ? (
                    <p className="muted" style={{ margin: 0 }}>
                      No findings recorded for this scan.
                    </p>
                  ) : (
                    <div className="list-rows">
                      {scanFindings.slice(0, 5).map((f) => (
                        <div key={f.id} className="list-row">
                          <div className="list-row-left">
                            <StatusBadge label={f.severity} />
                            <span className="list-row-title">{f.title}</span>
                          </div>
                        </div>
                      ))}
                    </div>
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
