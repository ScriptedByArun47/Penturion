import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  exportScanTelemetryJson,
  getScanAgentRunDetail,
  listAdminScans,
  listScanAgentRuns,
  subscribeAdminScanStream,
} from "../../api/admin";
import ThemeToggle from "../../components/common/ThemeToggle";
import type {
  AdminAgentRunDetail,
  AdminAgentRunSummary,
  AdminScanSummary,
} from "../../types";

type InspectorTab = "request" | "response" | "output" | "errors";
type AgentFilter = "all" | "findings" | "issues";

function formatHeaders(headers: Record<string, unknown>): string {
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${String(v)}`)
    .join("\n");
}

export default function AgentInspector() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialScanId = searchParams.get("scanId") ?? "";
  const initialAgentId = searchParams.get("agentId") ?? "";
  const initialTab = (searchParams.get("tab") as InspectorTab | null) ?? "response";

  const [scans, setScans] = useState<AdminScanSummary[]>([]);
  const [selectedScanId, setSelectedScanId] = useState(initialScanId);
  const [runs, setRuns] = useState<AdminAgentRunSummary[]>([]);
  const [selectedAgentId, setSelectedAgentId] = useState(initialAgentId);
  const [detail, setDetail] = useState<AdminAgentRunDetail | null>(null);
  const [activeTab, setActiveTab] = useState<InspectorTab>(initialTab);
  const [filterMode, setFilterMode] = useState<AgentFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copyNotice, setCopyNotice] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await listAdminScans(1, 50);
        if (cancelled) return;
        setScans(res.items);
        if (!selectedScanId && res.items.length > 0) {
          setSelectedScanId(res.items[0].id);
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load scans.");
      } finally {
        if (!cancelled) setLoadingList(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  useEffect(() => {
    if (!selectedScanId) return;
    let cancelled = false;
    setLoadingList(true);
    setError(null);
    (async () => {
      try {
        const res = await listScanAgentRuns(selectedScanId, 1, 100);
        if (cancelled) return;
        setRuns(res.items);
        if (res.items.length > 0 && !res.items.some((r) => r.agent_id === selectedAgentId)) {
          setSelectedAgentId(res.items[0].agent_id);
        } else if (res.items.length === 0) {
          setSelectedAgentId("");
          setDetail(null);
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load agent runs.");
      } finally {
        if (!cancelled) setLoadingList(false);
      }
    })();

    const currentScan = scans.find((s) => s.id === selectedScanId);
    if (currentScan && (currentScan.status === "running" || currentScan.status === "queued")) {
      const unsub = subscribeAdminScanStream(selectedScanId, () => {
        listScanAgentRuns(selectedScanId, 1, 100)
          .then((res) => {
            if (!cancelled) setRuns(res.items);
          })
          .catch(() => {});
      });
      return () => {
        cancelled = true;
        unsub();
      };
    }

    return () => {
      cancelled = true;
    };
  }, [selectedScanId, scans, selectedAgentId]);

  useEffect(() => {
    if (!selectedScanId || !selectedAgentId) return;
    let cancelled = false;
    setLoadingDetail(true);
    setError(null);
    (async () => {
      try {
        const res = await getScanAgentRunDetail(selectedScanId, selectedAgentId);
        if (!cancelled) setDetail(res);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load agent details.");
      } finally {
        if (!cancelled) setLoadingDetail(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId, selectedAgentId]);

  const filteredRuns = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return runs.filter((r) => {
      if (filterMode === "findings" && r.findings_count === 0) return false;
      if (filterMode === "issues" && r.status !== "failed" && r.attempt_number <= 1 && !r.error_message) {
        return false;
      }
      if (!q) return true;
      return (
        r.agent_id.toLowerCase().includes(q) ||
        r.agent_name.toLowerCase().includes(q) ||
        (r.error_message ?? "").toLowerCase().includes(q)
      );
    });
  }, [runs, filterMode, searchQuery]);

  const activeScan = scans.find((s) => s.id === selectedScanId);

  const tabText = useMemo(() => {
    if (!detail) return "";
    if (activeTab === "request") {
      if (detail.exchanges.length === 0) return "No HTTP requests recorded for this agent run.";
      return detail.exchanges
        .map((ex, idx) => {
          const hdrs = formatHeaders(ex.request_headers);
          const body = ex.request_body ? `\n\n${ex.request_body}` : "";
          const trunc = ex.request_truncated ? "\n[TRUNCATED]" : "";
          return `--- Exchange ${idx + 1} ---\n${ex.method} ${ex.url}\n${hdrs}${body}${trunc}`;
        })
        .join("\n\n");
    }
    if (activeTab === "response") {
      if (detail.exchanges.length === 0) return "No HTTP responses recorded for this agent run.";
      return detail.exchanges
        .map((ex, idx) => {
          const hdrs = formatHeaders(ex.response_headers);
          const body = ex.response_body ? `\n\n${ex.response_body}` : "";
          const trunc = ex.response_truncated ? "\n[TRUNCATED]" : "";
          return `--- Exchange ${idx + 1} (${ex.duration_ms ?? 0} ms) ---\nHTTP/1.1 ${ex.response_status ?? "ERR"}\n${hdrs}${body}${trunc}`;
        })
        .join("\n\n");
    }
    if (activeTab === "output") {
      const parts = [];
      if (detail.raw_tool_output) {
        parts.push(detail.raw_tool_output);
        if (detail.raw_output_truncated) parts.push("[RAW OUTPUT TRUNCATED]");
      }
      if (detail.parsed_findings.length > 0) {
        parts.push(`Parsed findings (${detail.parsed_findings.length}):\n${JSON.stringify(detail.parsed_findings, null, 2)}`);
      }
      return parts.join("\n\n") || "No tool output or findings recorded.";
    }
    return detail.error_detail || detail.error_message || "No errors or warnings recorded for this agent run.";
  }, [detail, activeTab]);

  const onCopy = async () => {
    if (!tabText) return;
    try {
      await navigator.clipboard.writeText(tabText);
      setCopyNotice("Copied to clipboard");
      setTimeout(() => setCopyNotice(null), 2000);
    } catch {
      setCopyNotice("Copy failed");
    }
  };

  const onExport = async () => {
    if (!selectedScanId) return;
    try {
      const jsonText = await exportScanTelemetryJson(selectedScanId);
      const blob = new Blob([jsonText], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `scan-${selectedScanId.slice(0, 8)}-telemetry.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Export failed.");
    }
  };

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <header className="page-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <h1 style={{ margin: 0 }}>Agent inspector</h1>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            {activeScan
              ? `Raw requests, responses and output for scan ${activeScan.id.slice(0, 8)} · ${activeScan.target_value}`
              : "Raw requests, responses and output"}
          </p>
        </div>
        <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
          <select
            aria-label="Select scan"
            value={selectedScanId}
            onChange={(e) => {
              setSelectedScanId(e.target.value);
              setSearchParams({ scanId: e.target.value });
            }}
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                {s.id.slice(0, 8)} · {s.target_value} ({s.status})
              </option>
            ))}
          </select>
          <ThemeToggle />
        </div>
      </header>

      {error && <div className="error" role="alert">{error}</div>}

      <div style={{ display: "grid", gridTemplateColumns: "290px 1fr", gap: 16, alignItems: "start" }}>
        <aside className="card" style={{ display: "grid", gap: 10 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <strong>Agents</strong>
            <span className="muted" style={{ fontSize: "0.78rem" }}>
              {runs.filter((r) => r.status === "completed").length} of {runs.length}
            </span>
          </div>
          <input
            type="search"
            placeholder="Search name or raw data"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <div style={{ display: "flex", gap: 6 }}>
            {(["all", "findings", "issues"] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                className={filterMode === mode ? "btn-primary btn-sm" : "btn-ghost btn-sm"}
                onClick={() => setFilterMode(mode)}
                style={{ textTransform: "capitalize" }}
              >
                {mode}
              </button>
            ))}
          </div>

          {loadingList ? (
            <div className="empty">Loading agents...</div>
          ) : filteredRuns.length === 0 ? (
            <div className="empty">No matching agent runs.</div>
          ) : (
            <div style={{ display: "grid", gap: 4, maxHeight: 540, overflowY: "auto" }}>
              {filteredRuns.map((run) => {
                const isSelected = run.agent_id === selectedAgentId;
                const badge =
                  run.status === "failed"
                    ? "Error"
                    : run.attempt_number > 1
                      ? "Retried"
                      : run.findings_count > 0
                        ? `${run.findings_count} found`
                        : "Done";
                return (
                  <button
                    key={run.id}
                    type="button"
                    onClick={() => {
                      setSelectedAgentId(run.agent_id);
                      setSearchParams({ scanId: selectedScanId, agentId: run.agent_id, tab: activeTab });
                    }}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 8,
                      padding: "8px 10px",
                      borderRadius: 8,
                      border: isSelected ? "1px solid var(--accent, #9CBE83)" : "1px solid transparent",
                      background: isSelected ? "var(--surface-2, rgba(255,255,255,0.04))" : "transparent",
                      color: "inherit",
                      textAlign: "left",
                      cursor: "pointer",
                    }}
                  >
                    <span style={{ fontSize: "0.84rem", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      <strong>{run.agent_id}</strong> {run.agent_name}
                    </span>
                    <span className="pill" style={{ fontSize: "0.7rem" }}>{badge}</span>
                  </button>
                );
              })}
            </div>
          )}
        </aside>

        <section className="card" style={{ display: "grid", gap: 14 }}>
          {loadingDetail ? (
            <div className="empty">Loading telemetry...</div>
          ) : !detail ? (
            <div className="empty">Select a scan and agent run to inspect telemetry.</div>
          ) : (
            <>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <h2 style={{ margin: 0, fontSize: "1.05rem" }}>
                  {detail.agent_id} {detail.agent_name}
                </h2>
                <span className="muted" style={{ fontSize: "0.82rem" }}>
                  Scan {detail.scan_id.slice(0, 8)} · {detail.duration_ms ? `${(detail.duration_ms / 1000).toFixed(1)}s` : detail.status}
                </span>
              </div>

              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
                <div style={{ display: "flex", gap: 8 }}>
                  {(
                    [
                      ["request", "Request"],
                      ["response", "Response"],
                      ["output", "Agent output"],
                      ["errors", "Errors and warnings"],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      className={activeTab === key ? "btn-primary btn-sm" : "btn-ghost btn-sm"}
                      onClick={() => setActiveTab(key)}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  {copyNotice && <span className="muted" style={{ fontSize: "0.78rem" }}>{copyNotice}</span>}
                  <button type="button" className="btn-ghost btn-sm" onClick={onCopy}>
                    Copy
                  </button>
                  <button type="button" className="btn-ghost btn-sm" onClick={onExport}>
                    Export JSON
                  </button>
                </div>
              </div>

              <div className="muted" style={{ fontSize: "0.78rem" }}>
                Live API telemetry · secrets redacted · shown as plain text
              </div>

              <pre
                style={{
                  margin: 0,
                  padding: 14,
                  borderRadius: 8,
                  border: "1px solid var(--border)",
                  background: "var(--surface-2, rgba(0,0,0,0.22))",
                  fontFamily: "var(--font-mono, monospace)",
                  fontSize: "0.82rem",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                  maxHeight: 380,
                  overflowY: "auto",
                }}
              >
                {tabText}
              </pre>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
                <div>
                  <div className="muted" style={{ fontSize: "0.78rem", marginBottom: 6 }}>Received from</div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    {detail.received_from.length === 0 ? (
                      <span className="muted" style={{ fontSize: "0.82rem" }}>Target seed</span>
                    ) : (
                      detail.received_from.map((src) => (
                        <button
                          key={src}
                          type="button"
                          className="btn-ghost btn-sm"
                          onClick={() => setSelectedAgentId(src)}
                        >
                          {src}
                        </button>
                      ))
                    )}
                  </div>
                </div>
                <div>
                  <div className="muted" style={{ fontSize: "0.78rem", marginBottom: 6 }}>Sent to</div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    {detail.sent_to.length === 0 ? (
                      <span className="muted" style={{ fontSize: "0.82rem" }}>Report only</span>
                    ) : (
                      detail.sent_to.map((tgt) => (
                        <button
                          key={tgt}
                          type="button"
                          className="btn-ghost btn-sm"
                          onClick={() => navigate(`/admin/data-flow?scanId=${encodeURIComponent(selectedScanId)}`)}
                        >
                          {tgt}
                        </button>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  );
}
