import { useEffect, useMemo, useState, type FormEvent } from "react";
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
  shortName: string;
  fullName: string;
  x: number;
  y: number;
  parents: string[];
  edgeLabel?: string;
  scannerKeys: string[];
}

const NODE_W = 132;
const NODE_H = 44;

const AGENT_GRAPH: AgentNodeDef[] = [
  // Column 1: vertical chain A01 -> A02 -> A03
  { id: "A01", shortName: "Subdomains", fullName: "Subdomain Discovery", x: 18, y: 120, parents: [], scannerKeys: ["a01", "subdomain"] },
  { id: "A02", shortName: "DNS", fullName: "DNS Enumeration", x: 18, y: 205, parents: ["A01"], edgeLabel: "subdomains", scannerKeys: ["a02", "dns"] },
  { id: "A03", shortName: "Live hosts", fullName: "Live Host Discovery", x: 18, y: 290, parents: ["A02"], edgeLabel: "records", scannerKeys: ["a03", "live"] },

  // Column 2: 7 surface & check agents branching from A03
  { id: "A04", shortName: "Ports", fullName: "Port Scanning", x: 245, y: 24, parents: ["A03"], edgeLabel: "hosts", scannerKeys: ["a04", "port"] },
  { id: "A05", shortName: "Crawl", fullName: "Web Crawling", x: 245, y: 98, parents: ["A03"], edgeLabel: "hosts", scannerKeys: ["a05", "crawl"] },
  { id: "A06", shortName: "Tech", fullName: "Tech Fingerprinting", x: 245, y: 172, parents: ["A03"], edgeLabel: "hosts", scannerKeys: ["a06", "tech"] },
  { id: "A07", shortName: "Directories", fullName: "Directory Discovery", x: 245, y: 246, parents: ["A03"], edgeLabel: "hosts", scannerKeys: ["a07", "dir"] },
  { id: "A11", shortName: "Headers", fullName: "Security Headers", x: 245, y: 320, parents: ["A03"], edgeLabel: "hosts", scannerKeys: ["a11", "header", "http"] },
  { id: "A12", shortName: "TLS", fullName: "TLS Configuration", x: 245, y: 394, parents: ["A03"], edgeLabel: "hosts", scannerKeys: ["a12", "tls", "ssl"] },
  { id: "A16", shortName: "Methods", fullName: "HTTP Methods", x: 245, y: 468, parents: ["A03"], edgeLabel: "hosts", scannerKeys: ["a16", "method"] },

  // Column 3: deep analysis agents
  { id: "A08", shortName: "Files", fullName: "Sensitive files", x: 470, y: 38, parents: ["A05"], edgeLabel: "URLs", scannerKeys: ["a08", "file", "backup"] },
  { id: "A09", shortName: "JavaScript", fullName: "JS Discovery", x: 470, y: 120, parents: ["A05"], edgeLabel: "scripts", scannerKeys: ["a09", "js", "javascript"] },
  { id: "A13", shortName: "CVE", fullName: "CVE Detection", x: 470, y: 196, parents: ["A06"], edgeLabel: "versions", scannerKeys: ["a13", "cve"] },
  { id: "A14", shortName: "Disclosure", fullName: "Info Disclosure", x: 470, y: 272, parents: ["A05"], edgeLabel: "URLs", scannerKeys: ["a14", "disclosure"] },
  { id: "A15", shortName: "Cookies", fullName: "Cookie Security", x: 470, y: 348, parents: ["A11"], edgeLabel: "cookies", scannerKeys: ["a15", "cookie"] },

  // Column 4: secret & active parameter analysis
  { id: "A10", shortName: "Secrets", fullName: "Secret Analysis", x: 675, y: 120, parents: ["A09"], edgeLabel: "script text", scannerKeys: ["a10", "secret"] },
  { id: "A17", shortName: "Parameters", fullName: "Active Parameter Analysis", x: 675, y: 245, parents: ["A05", "A09"], edgeLabel: "endpoints", scannerKeys: ["a17", "param"] },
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
  const [flowPaused, setFlowPaused] = useState(false);
  const [selectedAgentId, setSelectedAgentId] = useState<string>("A08");
  const [replayPct, setReplayPct] = useState(100);
  const [replaying, setReplaying] = useState(false);
  const [zoomLevel, setZoomLevel] = useState(1);
  const [focusCenter, setFocusCenter] = useState<{ x: number; y: number } | null>(null);
  const [nowTick, setNowTick] = useState(() => Date.now());

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      listScans(),
      listProjects(),
      listAuthorizationRequests(),
    ])
      .then(async ([scanList, projectList, requestList]) => {
        const targetLists = await Promise.all(
          projectList.map((p) => listTargets(p.id).catch(() => [] as Target[])),
        );
        if (cancelled) return;
        setScans(scanList);
        setTargets(targetLists.flat());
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
      })
      .catch((err) => {
        if (!cancelled) setError(errorMessage(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [requestedTargetId]);

  useEffect(() => {
    if (!selectedScanId) return;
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
    const pollTimer = window.setInterval(() => {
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
    }, 2000);
    const clockTimer = window.setInterval(() => setNowTick(Date.now()), 1000);
    return () => {
      window.clearInterval(pollTimer);
      window.clearInterval(clockTimer);
    };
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

  const isSelectedScanLive =
    selectedScan?.status === "running" || selectedScan?.status === "queued";

  const agentStatusMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const node of AGENT_GRAPH) {
      const ex = execByAgent.get(node.id);
      if (ex) {
        map.set(node.id, ex.status);
        continue;
      }
      if (!isSelectedScanLive) {
        map.set(node.id, "pending");
        continue;
      }
      if (selectedScan?.status === "queued") {
        map.set(node.id, node.id === "A01" ? "running" : "pending");
        continue;
      }
      // Infer live active frontier for running scans before final DB flush
      const parentsDone =
        node.parents.length === 0 ||
        node.parents.every((pid) => execByAgent.get(pid)?.status === "completed");
      map.set(node.id, parentsDone ? "running" : "pending");
    }
    return map;
  }, [execByAgent, isSelectedScanLive, selectedScan?.status]);

  const handleSelectAgent = (nodeId: string) => {
    const node = AGENT_GRAPH.find((n) => n.id === nodeId);
    if (!node) return;
    if (selectedAgentId === nodeId && zoomLevel > 1.05) {
      // Clicking the already-focused agent zooms back out to full view
      setZoomLevel(1);
      setFocusCenter(null);
      return;
    }
    setSelectedAgentId(nodeId);
    setZoomLevel((z) => Math.max(z, 1.38));
    setFocusCenter({ x: node.x + NODE_W / 2, y: node.y + NODE_H / 2 });
  };

  const handleZoomIn = () => {
    const node = AGENT_GRAPH.find((n) => n.id === selectedAgentId);
    setZoomLevel((z) => Math.min(2.2, Number((z + 0.25).toFixed(2))));
    if (!focusCenter && node) {
      setFocusCenter({ x: node.x + NODE_W / 2, y: node.y + NODE_H / 2 });
    }
  };

  const handleZoomOut = () => {
    setZoomLevel((z) => {
      const next = Math.max(0.75, Number((z - 0.25).toFixed(2)));
      if (next <= 1) setFocusCenter(null);
      return next;
    });
  };

  const handleZoomReset = () => {
    setZoomLevel(1);
    setFocusCenter(null);
  };

  const svgViewBox = useMemo(() => {
    const baseW = 830;
    const baseH = 530;
    const w = baseW / zoomLevel;
    const h = baseH / zoomLevel;
    const cx = focusCenter ? focusCenter.x : baseW / 2;
    const cy = focusCenter ? focusCenter.y : baseH / 2;
    const x = Math.max(0, Math.min(baseW - w, cx - w / 2));
    const y = Math.max(0, Math.min(baseH - h, cy - h / 2));
    return `${x.toFixed(1)} ${y.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)}`;
  }, [zoomLevel, focusCenter]);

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
    if (isSelectedScanLive && selectedScan?.started_at) {
      return Math.max(
        0,
        Math.round((nowTick - new Date(selectedScan.started_at).getTime()) / 1000),
      );
    }
    const sumMs = scanExecutions.reduce((acc, e) => acc + (e.duration_ms ?? 0), 0);
    return Math.round(sumMs / 1000);
  }, [selectedScan, scanExecutions, isSelectedScanLive, nowTick]);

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
          <div className="toolbar" style={{ gap: 10 }}>
            <h1 className="page-title">Execution explorer</h1>
            {isSelectedScanLive && (
              <span className="pill" style={{ gap: 6, color: "#38bdf8", borderColor: "rgba(56,189,248,0.4)" }}>
                <span className="live-dot" /> Live
              </span>
            )}
          </div>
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
            {doneAgents || scanExecutions.length} / {AGENT_GRAPH.length}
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
              {viewMode === "network" && (
                <div className="toolbar" style={{ gap: 4, marginRight: 8 }}>
                  <button
                    type="button"
                    className="btn-ghost btn-sm"
                    onClick={handleZoomOut}
                    title="Zoom out"
                    aria-label="Zoom out"
                  >
                    &minus;
                  </button>
                  <span className="mono muted" style={{ minWidth: 42, textAlign: "center" }}>
                    {Math.round(zoomLevel * 100)}%
                  </span>
                  <button
                    type="button"
                    className="btn-ghost btn-sm"
                    onClick={handleZoomIn}
                    title="Zoom in"
                    aria-label="Zoom in"
                  >
                    +
                  </button>
                  <button
                    type="button"
                    className="btn-ghost btn-sm"
                    onClick={handleZoomReset}
                    title="Reset zoom"
                  >
                    Fit
                  </button>
                </div>
              )}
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
                style={{ width: 150, accentColor: "var(--brand-color)" }}
              />
            </div>
          </div>

          {isSelectedScanLive && (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 10,
                marginBottom: 10,
                padding: "8px 12px",
                borderRadius: 6,
                background: "var(--panel-subtle)",
                border: "1px solid var(--line)",
                fontSize: "0.82rem",
              }}
            >
              <span className="live-dot" />
              <span>
                <strong>{selectedScan?.status === "queued" ? "Queued" : "Scanning"}</strong> &middot;{" "}
                {doneAgents} of {AGENT_GRAPH.length} agents finished &middot; Elapsed {formatClock(totalDurationSec)}
              </span>
              <div
                style={{
                  flex: 1,
                  height: 6,
                  borderRadius: 9999,
                  background: "var(--line)",
                  overflow: "hidden",
                }}
              >
                <div
                  className="gantt-bar-running"
                  style={{
                    height: "100%",
                    width: `${Math.max(8, Math.round((doneAgents / AGENT_GRAPH.length) * 100))}%`,
                    transition: "width 0.4s ease",
                  }}
                />
              </div>
            </div>
          )}

          {viewMode === "network" ? (
            <>
              <div className="network-canvas" style={{ padding: "8px 8px 12px" }}>
                <svg
                  viewBox={svgViewBox}
                  style={{
                    width: "100%",
                    height: "auto",
                    display: "block",
                    transition: "all 0.28s ease-out",
                  }}
                >
                  {/* Edges */}
                  {AGENT_GRAPH.flatMap((node) =>
                    node.parents.map((pid) => {
                      const parent = AGENT_GRAPH.find((p) => p.id === pid);
                      if (!parent) return null;

                      const isVertical = parent.x === node.x;
                      const x1 = isVertical ? parent.x + NODE_W / 2 : parent.x + NODE_W;
                      const y1 = isVertical ? parent.y + NODE_H : parent.y + NODE_H / 2;
                      const x2 = isVertical ? node.x + NODE_W / 2 : node.x;
                      const y2 = isVertical ? node.y : node.y + NODE_H / 2;

                      const midX = (x1 + x2) / 2;
                      const midY = (y1 + y2) / 2;
                      const d = isVertical
                        ? `M ${x1} ${y1} L ${x2} ${y2}`
                        : `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;

                      const onPath = activePath.has(node.id) && activePath.has(pid);
                      const risk = agentRiskMap.get(node.id) ?? { count: 0, topSev: "none" };
                      const dimmed =
                        highlightImportant && risk.topSev !== "critical" && risk.topSev !== "high";
                      const strokeColor = onPath
                        ? "#f59e0b"
                        : dimmed
                          ? "rgba(148,163,184,0.2)"
                          : SEV_COLOR[risk.topSev] ?? "#22c55e";

                      const parentExec = execByAgent.get(pid);
                      const metricNum = parentExec?.assets_discovered ?? 0;
                      const badgeText = node.edgeLabel
                        ? metricNum > 0
                          ? `${metricNum} ${node.edgeLabel}`
                          : node.edgeLabel
                        : "";

                      return (
                        <g
                          key={`${pid}-${node.id}`}
                          onClick={() => handleSelectAgent(node.id)}
                          style={{ cursor: "pointer", opacity: dimmed ? 0.25 : 1 }}
                        >
                          <path
                            d={d}
                            fill="none"
                            stroke={strokeColor}
                            strokeWidth={onPath ? 2.8 : 1.5}
                            strokeOpacity={0.35}
                          />
                          <path
                            d={d}
                            fill="none"
                            stroke={strokeColor}
                            strokeWidth={onPath ? 2.8 : 1.5}
                            className={flowPaused ? "flow-edge-paused" : "flow-edge-animated"}
                          />
                          {badgeText && (
                            <g transform={`translate(${midX}, ${midY})`}>
                              <rect
                                x={-32}
                                y={-10}
                                width={64}
                                height={20}
                                rx={4}
                                fill="var(--panel-subtle)"
                                stroke="var(--line)"
                                strokeWidth={1}
                              />
                              <text
                                textAnchor="middle"
                                dy="3.5"
                                fontSize="9.5"
                                fill="var(--text-secondary)"
                              >
                                {badgeText}
                              </text>
                            </g>
                          )}
                        </g>
                      );
                    }),
                  )}

                  {/* Rectangular Agent Nodes */}
                  {AGENT_GRAPH.map((node, idx) => {
                    const risk = agentRiskMap.get(node.id) ?? { count: 0, topSev: "none" };
                    const liveStatus = agentStatusMap.get(node.id) ?? "pending";
                    const isSelected = selectedAgentId === node.id;
                    const visibleByReplay = replayPct >= ((idx + 1) / AGENT_GRAPH.length) * 100;
                    const dimmed =
                      !visibleByReplay ||
                      (highlightImportant && risk.topSev !== "critical" && risk.topSev !== "high");
                    const accentColor =
                      liveStatus === "running"
                        ? "#38bdf8"
                        : liveStatus === "failed"
                          ? "#f87171"
                          : SEV_COLOR[risk.topSev] ?? "#22c55e";
                    const findingLabel =
                      liveStatus === "running"
                        ? "Scanning..."
                        : liveStatus === "failed"
                          ? "Failed"
                          : liveStatus === "pending" && isSelectedScanLive
                            ? "Waiting..."
                            : risk.count === 0
                              ? "No findings"
                              : risk.count === 1
                                ? "1 finding"
                                : `${risk.count} findings`;

                    return (
                      <g
                        key={node.id}
                        transform={`translate(${node.x}, ${node.y})`}
                        onClick={() => handleSelectAgent(node.id)}
                        className={liveStatus === "running" ? "agent-running-pulse" : undefined}
                        style={{
                          cursor: "pointer",
                          opacity: dimmed ? 0.25 : liveStatus === "pending" && isSelectedScanLive ? 0.6 : 1,
                        }}
                      >
                        <rect
                          width={NODE_W}
                          height={NODE_H}
                          rx={6}
                          fill="var(--panel)"
                          stroke={
                            isSelected
                              ? "#f59e0b"
                              : liveStatus === "running"
                                ? "#38bdf8"
                                : "var(--line)"
                          }
                          strokeWidth={isSelected || liveStatus === "running" ? 2 : 1}
                        />
                        <rect
                          x={0}
                          y={0}
                          width={4}
                          height={NODE_H}
                          rx={2}
                          fill={accentColor}
                        />
                        <rect
                          x={10}
                          y={11}
                          width={24}
                          height={16}
                          rx={3}
                          fill="var(--panel-subtle)"
                          stroke="var(--line)"
                          strokeWidth={0.75}
                        />
                        <text
                          x={22}
                          y={22}
                          textAnchor="middle"
                          fontSize="8.5"
                          fontWeight="700"
                          fill={accentColor}
                        >
                          {node.id}
                        </text>
                        <text
                          x={40}
                          y={19}
                          fontSize="11"
                          fontWeight="600"
                          fill="var(--text)"
                        >
                          {node.shortName}
                        </text>
                        <text
                          x={40}
                          y={33}
                          fontSize="9.5"
                          fill="var(--muted)"
                        >
                          {findingLabel}
                        </text>
                      </g>
                    );
                  })}
                </svg>

                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                    padding: "8px 12px 0",
                    flexWrap: "wrap",
                  }}
                >
                  <div className="network-legend" style={{ marginTop: 0 }}>
                    <span><span className="legend-dot" style={{ background: "#f87171", borderRadius: 2 }} /> Critical</span>
                    <span><span className="legend-dot" style={{ background: "#fb923c", borderRadius: 2 }} /> High</span>
                    <span><span className="legend-dot" style={{ background: "#facc15", borderRadius: 2 }} /> Medium</span>
                    <span><span className="legend-dot" style={{ background: "#60a5fa", borderRadius: 2 }} /> Low or info</span>
                    <span><span className="legend-dot" style={{ background: "#22c55e", borderRadius: 2 }} /> No findings</span>
                    <span className="muted">Select an agent or a flow line.</span>
                  </div>
                  <button
                    type="button"
                    className="btn-ghost btn-sm"
                    onClick={() => setFlowPaused((p) => !p)}
                  >
                    {flowPaused ? "Resume flow" : "Pause flow"}
                  </button>
                </div>
              </div>
            </>
          ) : (
            <div className="gantt-rows">
              {AGENT_GRAPH.map((node, idx) => {
                const ex = execByAgent.get(node.id);
                const status = agentStatusMap.get(node.id) ?? "pending";
                const leftPct = (idx * 5) % 65;
                const widthPct = status === "pending" ? 0 : status === "running" ? 28 : 18;
                const visible = Math.min(widthPct, Math.max(0, replayPct - leftPct));
                return (
                  <div
                    key={node.id}
                    className={`gantt-row${selectedAgentId === node.id ? " gantt-row-selected" : ""}`}
                    onClick={() => handleSelectAgent(node.id)}
                  >
                    <span style={{ fontSize: "0.8rem", display: "flex", alignItems: "center", gap: 6 }}>
                      {status === "running" && <span className="live-dot" />}
                      {node.id} {node.shortName}
                    </span>
                    <div className="gantt-track">
                      {visible > 0 && (
                        <div
                          className={`gantt-bar${status === "running" ? " gantt-bar-running" : ""}`}
                          style={{
                            left: `${leftPct}%`,
                            width: `${visible}%`,
                            background:
                              status === "failed"
                                ? "#f87171"
                                : status === "running"
                                  ? undefined
                                  : "#22c55e",
                          }}
                        />
                      )}
                    </div>
                    <span className="mono muted" style={{ textAlign: "right" }}>
                      {status === "running"
                        ? "Live"
                        : ex?.duration_ms
                          ? `${Math.round(ex.duration_ms / 1000)}s`
                          : "—"}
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
                    <span
                      style={{
                        fontSize: "0.83rem",
                        fontWeight: 500,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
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
