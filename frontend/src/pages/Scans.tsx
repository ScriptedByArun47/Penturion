import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  cancelScan,
  createScan,
  getScan,
  listScanExecutions,
  listScans,
} from "../api/scans";
import { listFindings } from "../api/findings";
import { listProjects } from "../api/projects";
import { listTargets } from "../api/targets";
import { listAuthorizationRequests } from "../api/authorization";
import type { AgentExecution, AuthorizationRequest, Finding, Scan, Target } from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

interface AgentNodeDef {
  id: string;
  label: string;
  fullName: string;
  x: number;
  y: number;
  parents: string[];
  scannerKeys: string[];
}

const AGENT_GRAPH: AgentNodeDef[] = [
  { id: "A01", label: "A01 Subdomains", fullName: "Subdomain Discovery", x: 75, y: 175, parents: [], scannerKeys: ["a01", "subdomain"] },
  { id: "A02", label: "A02 DNS", fullName: "DNS Enumeration", x: 165, y: 175, parents: ["A01"], scannerKeys: ["a02", "dns"] },
  { id: "A03", label: "A03 Live hosts", fullName: "Live Host Discovery", x: 255, y: 175, parents: ["A02"], scannerKeys: ["a03", "live"] },

  { id: "A04", label: "A04 Ports", fullName: "Port Scanning", x: 390, y: 60, parents: ["A03"], scannerKeys: ["a04", "port"] },
  { id: "A05", label: "A05 Crawl", fullName: "Web Crawling", x: 390, y: 120, parents: ["A03"], scannerKeys: ["a05", "crawl"] },
  { id: "A06", label: "A06 Tech", fullName: "Tech Fingerprinting", x: 390, y: 180, parents: ["A03"], scannerKeys: ["a06", "tech"] },
  { id: "A07", label: "A07 Directories", fullName: "Directory Discovery", x: 390, y: 240, parents: ["A03"], scannerKeys: ["a07", "dir"] },
  { id: "A11", label: "A11 Headers", fullName: "Security Headers", x: 390, y: 300, parents: ["A03"], scannerKeys: ["a11", "header"] },
  { id: "A12", label: "A12 TLS", fullName: "TLS Configuration", x: 390, y: 355, parents: ["A03"], scannerKeys: ["a12", "tls", "ssl"] },
  { id: "A16", label: "A16 Methods", fullName: "HTTP Methods", x: 390, y: 410, parents: ["A03"], scannerKeys: ["a16", "method"] },

  { id: "A08", label: "A08 Files", fullName: "Sensitive Files", x: 560, y: 75, parents: ["A05"], scannerKeys: ["a08", "file", "backup"] },
  { id: "A09", label: "A09 JavaScript", fullName: "JS Discovery", x: 560, y: 135, parents: ["A05"], scannerKeys: ["a09", "js", "javascript"] },
  { id: "A13", label: "A13 CVE", fullName: "CVE Detection", x: 560, y: 195, parents: ["A06"], scannerKeys: ["a13", "cve"] },
  { id: "A14", label: "A14 Disclosure", fullName: "Info Disclosure", x: 560, y: 255, parents: ["A05"], scannerKeys: ["a14", "disclosure"] },
  { id: "A15", label: "A15 Cookies", fullName: "Cookie Security", x: 560, y: 315, parents: ["A11"], scannerKeys: ["a15", "cookie"] },

  { id: "A10", label: "A10 Secrets", fullName: "Secret Analysis", x: 705, y: 135, parents: ["A09"], scannerKeys: ["a10", "secret"] },
];

const SEV_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  informational: 0,
};

const SEV_COLOR: Record<string, string> = {
  critical: "#f87171",
  high: "#fb923c",
  medium: "#facc15",
  low: "#60a5fa",
  informational: "#60a5fa",
  none: "#22c55e",
};

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong.";
}

function formatClock(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
}

function traceAncestors(nodeId: string): Set<string> {
  const visited = new Set<string>();
  const stack = [nodeId];
  while (stack.length > 0) {
    const curr = stack.pop()!;
    if (visited.has(curr)) continue;
    visited.add(curr);
    const def = AGENT_GRAPH.find((n) => n.id === curr);
    if (def) stack.push(...def.parents);
  }
  return visited;
}

export default function Scans() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const requestedTargetId = searchParams.get("target");

  const [scans, setScans] = useState<Scan[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [requests, setRequests] = useState<AuthorizationRequest[]>([]);

  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [showNewScan, setShowNewScan] = useState(Boolean(requestedTargetId));
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [selectedRequestId, setSelectedRequestId] = useState("");
  const [scanType, setScanType] = useState<"web" | "full">("full");

  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
  const [scanFindings, setScanFindings] = useState<Finding[]>([]);
  const [scanExecutions, setScanExecutions] = useState<AgentExecution[]>([]);

  const [viewMode, setViewMode] = useState<"network" | "timeline">("network");
  const [highlightImportant, setHighlightImportant] = useState(false);
  const [selectedAgentId, setSelectedAgentId] = useState<string>("A08");
  const [replayPct, setReplayPct] = useState(100);
  const [replaying, setReplaying] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [scanList, projectList, requestList] = await Promise.all([
        listScans(),
        listProjects(),
        listAuthorizationRequests(),
      ]);
      const targetLists = await Promise.all(
        projectList.map((p) => listTargets(p.id).catch(() => [] as Target[])),
      );
      const allTargets = targetLists.flat();
      setScans(scanList);
      setTargets(allTargets);
      setRequests(requestList);

      const approved = requestList.filter((r) => r.status === "approved");
      setSelectedRequestId((prev) => {
        if (requestedTargetId) {
          const match = approved.find((r) => r.target_id === requestedTargetId);
          if (match) return match.id;
        }
        return prev && approved.some((r) => r.id === prev) ? prev : approved[0]?.id ?? "";
      });
      setSelectedScanId((prev) =>
        prev && scanList.some((s) => s.id === prev) ? prev : scanList[0]?.id ?? null,
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [requestedTargetId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!selectedScanId) {
      setSelectedScan(null);
      setScanFindings([]);
      setScanExecutions([]);
      return;
    }
    let cancelled = false;
    Promise.all([
      getScan(selectedScanId),
      listFindings(selectedScanId).catch(() => [] as Finding[]),
      listScanExecutions(selectedScanId).catch(() => [] as AgentExecution[]),
    ])
      .then(([detail, findings, executions]) => {
        if (cancelled) return;
        setSelectedScan(detail);
        setScanFindings(findings);
        setScanExecutions(executions);
      })
      .catch((err) => {
        if (!cancelled) setError(errorMessage(err));
      });
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  const hasActiveScan = useMemo(
    () => scans.some((s) => s.status === "queued" || s.status === "running"),
    [scans],
  );

  useEffect(() => {
    if (!hasActiveScan) return;
    const timer = window.setInterval(() => {
      void listScans().then(setScans).catch(() => {});
      if (selectedScanId) {
        void Promise.all([
          getScan(selectedScanId),
          listFindings(selectedScanId).catch(() => [] as Finding[]),
          listScanExecutions(selectedScanId).catch(() => [] as AgentExecution[]),
        ])
          .then(([detail, findings, executions]) => {
            setSelectedScan(detail);
            setScanFindings(findings);
            setScanExecutions(executions);
          })
          .catch(() => {});
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [hasActiveScan, selectedScanId]);

  useEffect(() => {
    if (!replaying) return;
    const timer = window.setInterval(() => {
      setReplayPct((prev) => {
        if (prev >= 100) {
          setReplaying(false);
          return 100;
        }
        return Math.min(100, prev + 6);
      });
    }, 110);
    return () => window.clearInterval(timer);
  }, [replaying]);

  const approvedRequests = useMemo(
    () => requests.filter((r) => r.status === "approved"),
    [requests],
  );
  const targetMap = useMemo(
    () => new Map(targets.map((t) => [t.id, t.value])),
    [targets],
  );
  const execByAgent = useMemo(
    () => new Map(scanExecutions.map((e) => [e.agent_id, e])),
    [scanExecutions],
  );

  const findingsByAgent = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const node of AGENT_GRAPH) map.set(node.id, []);
    for (const f of scanFindings) {
      const sn = f.scanner_name.toLowerCase();
      const matched = AGENT_GRAPH.find((n) => n.scannerKeys.some((k) => sn.includes(k)));
      if (matched) {
        map.get(matched.id)!.push(f);
      }
    }
    return map;
  }, [scanFindings]);

  const agentRiskMap = useMemo(() => {
    const map = new Map<string, { count: number; topSev: string }>();
    for (const node of AGENT_GRAPH) {
      const list = findingsByAgent.get(node.id) ?? [];
      const ex = execByAgent.get(node.id);
      const count = Math.max(list.length, ex?.findings_count ?? 0);
      let topSev = "none";
      let best = -1;
      for (const f of list) {
        const r = SEV_RANK[f.severity.toLowerCase()] ?? 0;
        if (r > best) {
          best = r;
          topSev = f.severity.toLowerCase();
        }
      }
      if (topSev === "none" && count > 0) topSev = "medium";
      map.set(node.id, { count, topSev });
    }
    return map;
  }, [findingsByAgent, execByAgent]);

  const activePath = useMemo(() => traceAncestors(selectedAgentId), [selectedAgentId]);

  const onStartScan = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedRequestId) return;
    const authReq = approvedRequests.find((r) => r.id === selectedRequestId);
    if (!authReq) return;
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      const created = await createScan({
        target_id: authReq.target_id,
        authorization_request_id: authReq.id,
        scan_type: scanType,
      });
      setScans((prev) => [created, ...prev]);
      setSelectedScanId(created.id);
      setShowNewScan(false);
      setNotice(`Scan queued (${created.id.slice(0, 8)}).`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const onCancelScan = async () => {
    if (!selectedScan) return;
    try {
      const updated = await cancelScan(selectedScan.id);
      setSelectedScan(updated);
      setScans((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
      setNotice("Scan cancellation requested.");
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const criticalCount = scanFindings.filter((f) => f.severity.toLowerCase() === "critical").length;
  const highCount = scanFindings.filter((f) => f.severity.toLowerCase() === "high").length;
  const doneAgents = scanExecutions.filter((e) => e.status === "completed").length;
  const totalDurationSec = useMemo(() => {
    if (selectedScan?.started_at && selectedScan?.completed_at) {
      return Math.max(
        1,
        Math.round(
          (new Date(selectedScan.completed_at).getTime() -
            new Date(selectedScan.started_at).getTime()) /
            1000,
        ),
      );
    }
    const sumMs = scanExecutions.reduce((acc, e) => acc + (e.duration_ms ?? 0), 0);
    return Math.round(sumMs / 1000);
  }, [selectedScan, scanExecutions]);

  const selectedNode = AGENT_GRAPH.find((n) => n.id === selectedAgentId) ?? AGENT_GRAPH[0];
  const selectedNodeExec = execByAgent.get(selectedNode.id);
  const selectedNodeFindings = findingsByAgent.get(selectedNode.id) ?? [];

  const importantFinds = useMemo(
    () =>
      [...scanFindings]
        .sort(
          (a, b) =>
            (SEV_RANK[b.severity.toLowerCase()] ?? 0) -
            (SEV_RANK[a.severity.toLowerCase()] ?? 0),
        )
        .slice(0, 5),
    [scanFindings],
  );

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading execution explorer...</div>
      </div>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Execution explorer</h1>
          <p className="page-subtitle">
            {selectedScan
              ? `Scan ${selectedScan.id.slice(0, 8)} · ${
                  targetMap.get(selectedScan.target_id) ?? selectedScan.target_id
                } · ${selectedScan.status}`
              : "Launch and inspect 16-agent execution graphs."}
          </p>
        </div>
        <div className="page-actions">
          {scans.length > 0 && (
            <select
              value={selectedScanId ?? ""}
              onChange={(e) => setSelectedScanId(e.target.value)}
              aria-label="Select scan"
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id.slice(0, 8)} · {targetMap.get(s.target_id) ?? s.target_id} ({s.status})
                </option>
              ))}
            </select>
          )}
          <button
            type="button"
            className={highlightImportant ? "btn-primary" : "btn-ghost"}
            onClick={() => setHighlightImportant((v) => !v)}
          >
            Highlight important only
          </button>
          <ThemeToggle />
          {selectedScan && (selectedScan.status === "queued" || selectedScan.status === "running") && (
            <button type="button" className="btn-danger" onClick={() => void onCancelScan()}>
              Stop scan
            </button>
          )}
          <button
            type="button"
            className="btn-primary"
            onClick={() => setShowNewScan((v) => !v)}
          >
            New scan
          </button>
        </div>
      </div>

      {showNewScan && (
        <div className="card">
          <h2>Start authorized scan</h2>
          <form className="toolbar" onSubmit={onStartScan}>
            {approvedRequests.length > 0 ? (
              <>
                <select
                  value={selectedRequestId}
                  onChange={(e) => setSelectedRequestId(e.target.value)}
                  disabled={creating}
                  style={{ flex: 1, minWidth: 240 }}
                >
                  {approvedRequests.map((req) => (
                    <option key={req.id} value={req.id}>
                      {targetMap.get(req.target_id) ?? req.target_id} — {req.requested_scope}
                    </option>
                  ))}
                </select>
                <select
                  value={scanType}
                  onChange={(e) => setScanType(e.target.value as "web" | "full")}
                  disabled={creating}
                >
                  <option value="full">Full (16 Agents)</option>
                  <option value="web">Web (Quick Headers)</option>
                </select>
                <button type="submit" disabled={creating}>
                  {creating ? "Queueing..." : "Start scan"}
                </button>
              </>
            ) : (
              <span className="muted">Approve a target in Authorization before launching a scan.</span>
            )}
          </form>
        </div>
      )}

      {notice && <div className="notice" role="status">{notice}</div>}
      {error && <div className="error" role="alert">{error}</div>}

      <div className="grid5">
        <div className="kpi-card">
          <span className="kpi-label">Agents done</span>
          <span className="kpi-value">
            {doneAgents || scanExecutions.length} / 16
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Critical</span>
          <span className="kpi-value kpi-value-critical">{criticalCount}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">High</span>
          <span className="kpi-value kpi-value-high">{highCount}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">All findings</span>
          <span className="kpi-value">{scanFindings.length}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Scan time</span>
          <span className="kpi-value mono">{formatClock(totalDurationSec)}</span>
        </div>
      </div>

      <div className="grid-2-1">
        <div className="card">
          <div className="card-title-row">
            <div className="tab-group">
              <button
                type="button"
                className={`tab-btn${viewMode === "network" ? " active" : ""}`}
                onClick={() => setViewMode("network")}
              >
                Network
              </button>
              <button
                type="button"
                className={`tab-btn${viewMode === "timeline" ? " active" : ""}`}
                onClick={() => setViewMode("timeline")}
              >
                Timeline
              </button>
            </div>
            <div className="toolbar" style={{ flex: 1, justifyContent: "flex-end" }}>
              <button
                type="button"
                className="btn-ghost btn-sm"
                onClick={() => {
                  setReplayPct(0);
                  setReplaying(true);
                }}
              >
                Replay
              </button>
              <input
                type="range"
                min={0}
                max={100}
                value={replayPct}
                onChange={(e) => {
                  setReplaying(false);
                  setReplayPct(Number(e.target.value));
                }}
                aria-label="Replay scan progress"
                style={{ width: 160, accentColor: "var(--accent)" }}
              />
            </div>
          </div>

          {viewMode === "network" ? (
            <>
              <div className="network-canvas">
                <svg viewBox="0 0 780 445" style={{ width: "100%", height: "auto", display: "block" }}>
                  {AGENT_GRAPH.flatMap((node) =>
                    node.parents.map((pid) => {
                      const parent = AGENT_GRAPH.find((p) => p.id === pid);
                      if (!parent) return null;
                      const onPath = activePath.has(node.id) && activePath.has(pid);
                      const risk = agentRiskMap.get(node.id) ?? { count: 0, topSev: "none" };
                      const dimmed =
                        highlightImportant && risk.topSev !== "critical" && risk.topSev !== "high";
                      const strokeColor = onPath
                        ? "#f59e0b"
                        : dimmed
                          ? "rgba(148,163,184,0.18)"
                          : SEV_COLOR[risk.topSev] ?? "#475569";

                      return (
                        <line
                          key={`${pid}-${node.id}`}
                          x1={parent.x}
                          y1={parent.y}
                          x2={node.x}
                          y2={node.y}
                          stroke={strokeColor}
                          strokeWidth={onPath ? 3 : 1.5}
                          strokeOpacity={dimmed ? 0.3 : 0.85}
                        />
                      );
                    }),
                  )}

                  {AGENT_GRAPH.map((node, idx) => {
                    const risk = agentRiskMap.get(node.id) ?? { count: 0, topSev: "none" };
                    const isSelected = selectedAgentId === node.id;
                    const visibleByReplay = replayPct >= ((idx + 1) / AGENT_GRAPH.length) * 100;
                    const dimmed =
                      !visibleByReplay ||
                      (highlightImportant && risk.topSev !== "critical" && risk.topSev !== "high");
                    const color = SEV_COLOR[risk.topSev] ?? "#22c55e";
                    const isDiamond = risk.topSev === "critical" || risk.topSev === "high";

                    return (
                      <g
                        key={node.id}
                        transform={`translate(${node.x}, ${node.y})`}
                        onClick={() => setSelectedAgentId(node.id)}
                        style={{ cursor: "pointer", opacity: dimmed ? 0.28 : 1 }}
                      >
                        {isSelected && (
                          <circle r={20} fill="none" stroke="#f59e0b" strokeWidth={2.5} />
                        )}
                        {isDiamond ? (
                          <polygon
                            points="0,-15 15,0 0,15 -15,0"
                            fill="var(--panel)"
                            stroke={color}
                            strokeWidth={2.5}
                          />
                        ) : (
                          <circle
                            r={13}
                            fill="var(--panel)"
                            stroke={color}
                            strokeWidth={2.5}
                          />
                        )}
                        {risk.count > 0 && (
                          <text
                            textAnchor="middle"
                            dy="4"
                            fontSize="10"
                            fontWeight="700"
                            fill="var(--text)"
                          >
                            {risk.count}
                          </text>
                        )}
                        <text
                          y={28}
                          textAnchor="middle"
                          fontSize="11"
                          fontWeight={isSelected ? "700" : "500"}
                          fill={isSelected ? "#facc15" : "var(--text-secondary)"}
                        >
                          {node.label}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
              <div className="network-legend">
                <span><span className="legend-diamond" style={{ background: "#f87171" }} /> Critical</span>
                <span><span className="legend-diamond" style={{ background: "#fb923c" }} /> High</span>
                <span><span className="legend-dot" style={{ background: "#facc15" }} /> Medium</span>
                <span><span className="legend-dot" style={{ background: "#60a5fa" }} /> Low or info</span>
                <span><span className="legend-dot" style={{ background: "#22c55e" }} /> No findings</span>
                <span className="muted">Number inside a node = findings. Select an agent to trace its path.</span>
              </div>
            </>
          ) : (
            <div className="gantt-rows">
              {AGENT_GRAPH.map((node, idx) => {
                const ex = execByAgent.get(node.id);
                const status = ex?.status ?? "pending";
                const leftPct = (idx * 5) % 65;
                const widthPct = status === "pending" ? 0 : 18;
                const visible = Math.min(widthPct, Math.max(0, replayPct - leftPct));
                return (
                  <div
                    key={node.id}
                    className={`gantt-row${selectedAgentId === node.id ? " gantt-row-selected" : ""}`}
                    onClick={() => setSelectedAgentId(node.id)}
                  >
                    <span style={{ fontSize: "0.8rem" }}>{node.label}</span>
                    <div className="gantt-track">
                      {visible > 0 && (
                        <div
                          className="gantt-bar"
                          style={{
                            left: `${leftPct}%`,
                            width: `${visible}%`,
                            background: status === "failed" ? "#f87171" : "#22c55e",
                          }}
                        />
                      )}
                    </div>
                    <span className="mono muted" style={{ textAlign: "right" }}>
                      {ex?.duration_ms ? `${Math.round(ex.duration_ms / 1000)}s` : "—"}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div className="card">
            <div className="card-title-row">
              <h2>{selectedNode.id} {selectedNode.fullName}</h2>
              <span className="muted mono">
                {selectedNodeExec?.duration_ms ? `${Math.round(selectedNodeExec.duration_ms / 1000)}s` : "—"}
              </span>
            </div>
            <p className="muted" style={{ margin: "0 0 12px" }}>
              {selectedNodeExec?.status ?? "Ready"} &middot;{" "}
              {Array.from(activePath).reverse().join(" → ")}
            </p>

            {selectedNodeFindings.length > 0 ? (
              selectedNodeFindings.slice(0, 2).map((f) => (
                <div
                  key={f.id}
                  style={{
                    border: "1px solid var(--line)",
                    background: "var(--panel-subtle)",
                    borderRadius: 6,
                    padding: 12,
                    marginBottom: 10,
                  }}
                >
                  <div style={{ marginBottom: 6 }}>
                    <StatusBadge label={f.severity} />
                  </div>
                  <div style={{ fontWeight: 600, fontSize: "0.88rem", marginBottom: 4 }}>
                    {f.title}
                  </div>
                  <div className="muted mono" style={{ fontSize: "0.76rem" }}>
                    {f.description.slice(0, 80)}
                  </div>
                </div>
              ))
            ) : (
              <p className="muted" style={{ margin: "0 0 12px" }}>
                {selectedNodeExec
                  ? `Discovered ${selectedNodeExec.assets_discovered} assets and ${selectedNodeExec.findings_count} findings.`
                  : "No findings matched this agent."}
              </p>
            )}

            <button
              type="button"
              className="btn-ghost btn-block"
              onClick={() => navigate("/findings")}
            >
              Open in findings
            </button>
          </div>

          <div className="card">
            <h2>Important finds</h2>
            {importantFinds.length === 0 ? (
              <div className="empty" style={{ padding: "12px 0" }}>
                No findings recorded yet.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {importantFinds.map((f) => (
                  <div
                    key={f.id}
                    onClick={() => navigate("/findings")}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 10,
                      padding: "8px 10px",
                      borderRadius: 6,
                      border: "1px solid var(--line-soft)",
                      background: "var(--panel-subtle)",
                      cursor: "pointer",
                    }}
                  >
                    <StatusBadge label={f.severity} />
                    <span style={{ fontSize: "0.83rem", fontWeight: 500, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {f.title}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
