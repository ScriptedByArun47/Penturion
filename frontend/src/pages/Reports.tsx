import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { downloadReport, listReports } from "../api/reports";
import { listFindings } from "../api/findings";
import { compareScans } from "../api/scans";
import type { Finding, Report, ScanCompareResponse } from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

export default function Reports() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const isReviewerOnly = user?.role === "reviewer";
  const [signOffComment, setSignOffComment] = useState("");
  const [signOffStatus, setSignOffStatus] = useState<"Waiting for sign-off" | "Signed off" | "Sent back">("Waiting for sign-off");
  const [reports, setReports] = useState<Report[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [scanFindings, setScanFindings] = useState<Finding[]>([]);
  const [compareData, setCompareData] = useState<ScanCompareResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [downloadingKey, setDownloadingKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [audience, setAudience] = useState("technical");
  const [includeSummary, setIncludeSummary] = useState(true);
  const [includeScope, setIncludeScope] = useState(true);
  const [includeEvidence, setIncludeEvidence] = useState(true);
  const [onlyInReport, setOnlyInReport] = useState(false);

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

  const baselineReport = useMemo(() => {
    if (!selectedReport) return null;
    return (
      reports.find(
        (r) =>
          r.scan_id !== selectedReport.scan_id &&
          r.target === selectedReport.target,
      ) ??
      reports.find((r) => r.scan_id !== selectedReport.scan_id) ??
      null
    );
  }, [reports, selectedReport]);

  useEffect(() => {
    if (!selectedScanId || !baselineReport) return;
    let cancelled = false;
    compareScans(selectedScanId, baselineReport.scan_id)
      .then((res) => {
        if (!cancelled) setCompareData(res);
      })
      .catch(() => {
        if (!cancelled) setCompareData(null);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedScanId, baselineReport]);

  const onDownload = async (scanId: string, format: "json" | "text" | "pdf") => {
    setDownloadingKey(`${scanId}-${format}`);
    setError(null);
    try {
      await downloadReport(scanId, format, {
        audience,
        include_summary: includeSummary,
        include_scope: includeScope,
        include_evidence: includeEvidence,
        only_in_report: onlyInReport,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download report.");
    } finally {
      setDownloadingKey(null);
    }
  };

  const visibleFindings = useMemo(
    () =>
      scanFindings.filter((f) =>
        ["critical", "high", "medium", "low"].includes(f.severity.toLowerCase()),
      ),
    [scanFindings],
  );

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
          <h1 className="page-title">{isReviewerOnly ? "Scan report" : "Reports"}</h1>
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

      {isReviewerOnly && selectedReport && (
        <div className="card">
          <div className="card-title-row">
            <h2>Reviewer sign-off</h2>
            <StatusBadge label={signOffStatus} />
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <input
              type="text"
              value={signOffComment}
              onChange={(e) => setSignOffComment(e.target.value)}
              placeholder="Comment to the tester (required to send back)"
              aria-label="Reviewer sign-off comment"
            />
            <div className="toolbar" style={{ gap: 8 }}>
              <button
                type="button"
                className="btn-primary btn-sm"
                onClick={() => setSignOffStatus("Signed off")}
              >
                Sign off report
              </button>
              <button
                type="button"
                className="btn-danger btn-sm"
                disabled={!signOffComment.trim()}
                onClick={() => setSignOffStatus("Sent back")}
              >
                Send back
              </button>
            </div>
            <p className="muted" style={{ margin: 0, fontSize: "0.78rem" }}>
              Read the report below before you sign it off.
            </p>
          </div>
        </div>
      )}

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
            <label className="check-item">
              <input
                type="checkbox"
                checked={onlyInReport}
                onChange={(e) => setOnlyInReport(e.target.checked)}
              />
              <span>Only findings added to report</span>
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
          <div className="card-title-row">
            <h2>Formal report preview</h2>
            {selectedReport && (
              <span className="pill">PENTURION &middot; Confidential</span>
            )}
          </div>
          {!selectedReport ? (
            <div className="empty">Select a scan above to preview its report.</div>
          ) : (() => {
            const previewFindings = onlyInReport
              ? visibleFindings.filter((f) => f.in_report)
              : visibleFindings;
            const severityBoxes = [
              { label: "Critical", value: sev.critical ?? 0, color: "var(--critical-color)", cls: "kpi-card-critical" },
              { label: "High", value: sev.high ?? 0, color: "var(--high-color)", cls: "kpi-card-high" },
              { label: "Medium", value: sev.medium ?? 0, color: "var(--medium-color)", cls: "kpi-card-medium" },
              { label: "Low", value: sev.low ?? 0, color: "var(--info-color)", cls: "kpi-card-info" },
              { label: "Info", value: sev.informational ?? 0, color: "var(--text)", cls: "" },
            ];
            return (
              <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
                <div
                  style={{
                    paddingBottom: 14,
                    borderBottom: "1px solid var(--line)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-end",
                    flexWrap: "wrap",
                    gap: 12,
                  }}
                >
                  <div>
                    <div className="muted" style={{ fontSize: "0.75rem", letterSpacing: "0.08em", textTransform: "uppercase" }}>
                      PENTURION &middot; Confidential
                    </div>
                    <h3 style={{ fontSize: "1.35rem", margin: "4px 0 4px" }}>
                      Web security assessment
                    </h3>
                    <div className="muted" style={{ fontSize: "0.85rem" }}>
                      {selectedReport.project} &middot; {selectedReport.target} &middot; Audience: {audience}
                    </div>
                  </div>
                  <div className="mono muted" style={{ fontSize: "0.78rem", textAlign: "right" }}>
                    <div>Scan {selectedReport.scan_id.slice(0, 8)}</div>
                    <div>Generated {new Date(selectedReport.generated).toLocaleDateString()}</div>
                  </div>
                </div>

                {includeSummary && (
                  <section>
                    <h4 style={{ margin: "0 0 8px", fontSize: "0.98rem" }}>1. Executive summary</h4>
                    <p className="muted" style={{ margin: "0 0 12px", fontSize: "0.88rem", lineHeight: 1.5 }}>
                      This assessment identified {previewFindings.length} actionable findings across{" "}
                      <span className="mono">{selectedReport.target}</span> ({sev.critical ?? 0} critical,{" "}
                      {sev.high ?? 0} high, {sev.medium ?? 0} medium, and {sev.low ?? 0} low).
                      Prioritize critical and high-severity issues to reduce immediate exposure.
                    </p>
                    <div className="grid5">
                      {severityBoxes.map((b) => (
                        <div key={b.label} className={`kpi-card ${b.cls}`}>
                          <span className="kpi-value" style={{ color: b.color }}>{b.value}</span>
                          <span className="kpi-label">{b.label}</span>
                        </div>
                      ))}
                    </div>
                  </section>
                )}

                {includeScope && (
                  <section>
                    <h4 style={{ margin: "0 0 6px", fontSize: "0.98rem" }}>2. Scope and permission</h4>
                    <p className="muted" style={{ margin: 0, fontSize: "0.88rem", lineHeight: 1.5 }}>
                      Authorized target: <span className="mono">{selectedReport.target}</span> (Project:{" "}
                      {selectedReport.project}). All automated checks operated strictly within the approved
                      authorization window and target boundary.
                    </p>
                  </section>
                )}

                <section>
                  <h4 style={{ margin: "0 0 6px", fontSize: "0.98rem" }}>3. Method</h4>
                  <p className="muted" style={{ margin: 0, fontSize: "0.88rem", lineHeight: 1.5 }}>
                    Penturion executed its multi-agent pipeline (A01–A19): passive subdomain &amp; DNS enumeration,
                    live-host &amp; port probing, web crawling, technology &amp; TLS inspection, directory/secret
                    discovery, CVE matching, and dedicated SQLi, XSS, and parameter verification.
                  </p>
                </section>

                <section>
                  <h4 style={{ margin: "0 0 8px", fontSize: "0.98rem" }}>4. Findings summary</h4>
                  {previewFindings.length === 0 ? (
                    <p className="muted" style={{ margin: 0, fontSize: "0.86rem" }}>
                      {onlyInReport
                        ? "No findings have been marked 'Add to report' for this scan yet."
                        : "No findings recorded for this scan."}
                    </p>
                  ) : (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Finding</th>
                            <th>Agent</th>
                            <th>Severity</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {previewFindings.map((f) => (
                            <tr key={f.id}>
                              <td>{f.title}</td>
                              <td className="mono">{f.scanner_name}</td>
                              <td><StatusBadge label={f.severity} /></td>
                              <td><StatusBadge label={f.status ?? "new"} /></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>

                {includeEvidence && (
                  <section>
                    <h4 style={{ margin: "0 0 8px", fontSize: "0.98rem" }}>5. Finding details and fixes</h4>
                    {previewFindings.length === 0 ? (
                      <p className="muted" style={{ margin: 0, fontSize: "0.86rem" }}>
                        No finding details to display.
                      </p>
                    ) : (
                      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        {previewFindings.slice(0, 6).map((f) => {
                          const ev = f.evidence ?? {};
                          const url = typeof ev.url === "string" ? ev.url : typeof ev.matched_at === "string" ? ev.matched_at : "";
                          const method = typeof ev.method === "string" ? ev.method.toUpperCase() : "GET";
                          const pocCurl =
                            typeof ev.poc_curl === "string"
                              ? ev.poc_curl
                              : typeof ev.curl_command === "string"
                                ? ev.curl_command
                                : url
                                  ? `curl -i -sS ${method !== "GET" ? `-X ${method} ` : ""}"${url}"`
                                  : null;
                          const httpReq =
                            typeof ev.http_request === "string"
                              ? ev.http_request
                              : url
                                ? `${method} ${url} HTTP/1.1`
                                : null;
                          const httpResp =
                            typeof ev.http_response === "string"
                              ? ev.http_response
                              : ev.http_status
                                ? `HTTP/1.1 ${ev.http_status}${typeof ev.body_preview === "string" ? `\n\n${ev.body_preview}` : ""}`
                                : null;
                          const steps = Array.isArray(ev.reproduction_steps)
                            ? ev.reproduction_steps.map(String)
                            : url
                              ? [
                                  `Send ${method} request to ${url}.`,
                                  `Inspect the HTTP ${ev.http_status ?? 200} response for the reported condition.`,
                                ]
                              : ["Inspect target configuration for the reported condition."];
                          return (
                            <div
                              key={f.id}
                              style={{
                                padding: 12,
                                borderRadius: 8,
                                border: "1px solid var(--line)",
                                background: "var(--panel-subtle)",
                                display: "flex",
                                flexDirection: "column",
                                gap: 8,
                                fontSize: "0.84rem",
                              }}
                            >
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                                <strong>{f.title}</strong>
                                <StatusBadge label={f.severity} />
                              </div>
                              <div>
                                <span className="muted">Impact: </span>
                                <span>{f.description}</span>
                              </div>
                              <div>
                                <div className="muted" style={{ marginBottom: 4 }}>Steps to reproduce:</div>
                                <ol style={{ margin: 0, paddingLeft: 18 }}>
                                  {steps.map((s, idx) => (
                                    <li key={idx}>{s}</li>
                                  ))}
                                </ol>
                              </div>
                              {pocCurl && (
                                <div>
                                  <div className="muted" style={{ marginBottom: 4 }}>Proof of concept:</div>
                                  <pre className="code-box" style={{ margin: 0, padding: 8 }}>{pocCurl}</pre>
                                </div>
                              )}
                              {httpReq && (
                                <div>
                                  <div className="muted" style={{ marginBottom: 4 }}>HTTP request:</div>
                                  <pre className="code-box" style={{ margin: 0, padding: 8 }}>{httpReq}</pre>
                                </div>
                              )}
                              {httpResp && (
                                <div>
                                  <div className="muted" style={{ marginBottom: 4 }}>HTTP response:</div>
                                  <pre className="code-box" style={{ margin: 0, padding: 8 }}>{httpResp}</pre>
                                </div>
                              )}
                              <div>
                                <span className="muted">Fix: </span>
                                <span>{f.remediation}</span>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>
                )}

                <section>
                  <h4 style={{ margin: "0 0 6px", fontSize: "0.98rem" }}>6. Change since the previous scan</h4>
                  {compareData && baselineReport ? (
                    <p className="muted" style={{ margin: 0, fontSize: "0.88rem", lineHeight: 1.5 }}>
                      Compared with scan <span className="mono">{baselineReport.scan_id.slice(0, 8)}</span>:{" "}
                      <strong>{compareData.new_count}</strong> new,{" "}
                      <strong>{compareData.fixed_count}</strong> fixed, and{" "}
                      <strong>{compareData.still_open_count}</strong> still open.
                    </p>
                  ) : (
                    <p className="muted" style={{ margin: 0, fontSize: "0.86rem" }}>
                      No previous scan available for baseline comparison.
                    </p>
                  )}
                </section>

                <section>
                  <h4 style={{ margin: "0 0 6px", fontSize: "0.98rem" }}>7. Limitations</h4>
                  <p className="muted" style={{ margin: 0, fontSize: "0.84rem", lineHeight: 1.5 }}>
                    Automated checks validate point-in-time configuration and non-destructive parameter behavior.
                    Business logic flaws, authenticated multi-step workflows without credentials, and out-of-scope
                    third-party integrations require manual verification.
                  </p>
                </section>
              </div>
            );
          })()}
        </div>
      </div>
    </>
  );
}
