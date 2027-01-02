import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
  type MouseEvent,
  type WheelEvent,
} from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  cancelScan,
  compareScans,
  createScan,
  getScan,
  listScanExecutions,
  listScans,
} from "../api/scans";
import { listFindings } from "../api/findings";
import { listProjects } from "../api/projects";
import { listReports } from "../api/reports";
import { listTargets } from "../api/targets";
import { listAuthorizationRequests } from "../api/authorization";
import type {
  AgentExecution,
  AuthorizationRequest,
  Finding,
  Report,
  Scan,
  ScanCompareResponse,
  Target,
} from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";
import SlidingTabs from "../components/common/SlidingTabs";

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

const NODE_W = 140;
const NODE_H = 52;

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

  // Column 4: secret & active injection/parameter analysis
  { id: "A10", shortName: "Secrets", fullName: "Secret Analysis", x: 675, y: 95, parents: ["A09"], edgeLabel: "script text", scannerKeys: ["a10", "secret"] },
  { id: "A17", shortName: "Parameters", fullName: "Active Parameter Analysis", x: 675, y: 185, parents: ["A05", "A09"], edgeLabel: "endpoints", scannerKeys: ["a17", "param"] },
  { id: "A18", shortName: "SQLi", fullName: "SQL Injection Detection", x: 675, y: 275, parents: ["A05", "A08", "A09"], edgeLabel: "inputs", scannerKeys: ["a18", "sql"] },
  { id: "A19", shortName: "XSS", fullName: "XSS Detection", x: 675, y: 365, parents: ["A05", "A08", "A09"], edgeLabel: "inputs", scannerKeys: ["a19", "xss"] },
];

const SEV_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  informational: 0,
};

const SEV_COLOR: Record<string, string> = {
  critical: "var(--critical-color)",
  high: "var(--high-color)",
  medium: "var(--medium-color)",
  low: "var(--info-color)",
  informational: "var(--info-color)",
  none: "var(--success-color)",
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
  const requestedScanId = searchParams.get("scan");
  const requestedTab = searchParams.get("tab");

  const [scans, setScans] = useState<Scan[]>([]);
  const [reports, setReports] = useState<Report[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [requests, setRequests] = useState<AuthorizationRequest[]>([]);

  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [showNewScan, setShowNewScan] = useState(Boolean(requestedTargetId));
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [selectedRequestId, setSelectedRequestId] = useState("");
  const [scanType, setScanType] = useState<"web" | "full">("full");
  const [crawlDepth, setCrawlDepth] = useState<number>(2);
  const [maxCrawlUrls, setMaxCrawlUrls] = useState<number>(100);
  const [showAuthHeaders, setShowAuthHeaders] = useState(false);
  const [primaryAuthHeader, setPrimaryAuthHeader] = useState("");
  const [secondaryAuthHeader, setSecondaryAuthHeader] = useState("");
  const [loginUrl, setLoginUrl] = useState("");
  const [loginUsername, setLoginUsername] = useState("");
  const [loginPassword, setLoginPassword] = useState("");

  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
  const [scanFindings, setScanFindings] = useState<Finding[]>([]);
  const [scanExecutions, setScanExecutions] = useState<AgentExecution[]>([]);

  const [activeTab, setActiveTab] = useState<"live" | "history">(
    requestedTab === "history" ? "history" : "live",
  );
  const [viewMode, setViewMode] = useState<"network" | "timeline">("network");
  const [highlightImportant, setHighlightImportant] = useState(false);
  const [flowPaused, setFlowPaused] = useState(false);
  const [selectedAgentId, setSelectedAgentId] = useState<string>("A08");
  const [hoveredAgentId, setHoveredAgentId] = useState<string | null>(null);
  const [replayPct, setReplayPct] = useState(100);
  const [replaying, setReplaying] = useState(false);
  const [zoomLevel, setZoomLevel] = useState(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [isDragging, setIsDragging] = useState(false);
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const dragRef = useRef<{
    startX: number;
    startY: number;
    originPanX: number;
    originPanY: number;
  } | null>(null);
  const [nowTick, setNowTick] = useState(() => Date.now());

  const [baselineScanId, setBaselineScanId] = useState<string | null>(null);
  const [compareResult, setCompareResult] = useState<ScanCompareResponse | null>(null);
  const [compareLoading, setCompareLoading] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [showAllChanges, setShowAllChanges] = useState(false);

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      listScans(),
      listProjects(),
      listAuthorizationRequests(),
      listReports().catch(() => [] as Report[]),
    ])
      .then(async ([scanList, projectList, requestList, reportList]) => {
        const targetLists = await Promise.all(
          projectList.map((p) => listTargets(p.id).catch(() => [] as Target[])),
        );
        if (cancelled) return;
        setScans(scanList);
        setReports(reportList);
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
        setSelectedScanId((prev) => {
          if (requestedScanId && scanList.some((s) => s.id === requestedScanId)) {
            return requestedScanId;
          }
          return prev && scanList.some((s) => s.id === prev) ? prev : scanList[0]?.id ?? null;
        });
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
  }, [requestedTargetId, requestedScanId]);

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

  const zoomTowardPoint = (nextZoomRaw: number, clientPx?: number, clientPy?: number) => {
    const nextZoom = Math.max(0.4, Math.min(3, Number(nextZoomRaw.toFixed(3))));
    const rect = canvasRef.current?.getBoundingClientRect();
    const cx = clientPx ?? (rect ? rect.width / 2 : 415);
    const cy = clientPy ?? (rect ? rect.height / 2 : 265);
    setPan((prev) => {
      const ratio = nextZoom / zoomLevel;
      return {
        x: cx - (cx - prev.x) * ratio,
        y: cy - (cy - prev.y) * ratio,
      };
    });
    setZoomLevel(nextZoom);
  };

  const focusNodeAtZoom = (nodeId: string, targetZoom: number) => {
    const node = AGENT_GRAPH.find((n) => n.id === nodeId);
    if (!node) return;
    const clampedZoom = Math.max(0.4, Math.min(3, targetZoom));
    const rect = canvasRef.current?.getBoundingClientRect();
    const canvasW = rect?.width || 830;
    const canvasH = rect?.height || (canvasW * 530) / 830;
    const scaleX = canvasW / 830;
    const scaleY = canvasH / 530;
    const nodeCenterPxX = (node.x + NODE_W / 2) * scaleX;
    const nodeCenterPxY = (node.y + NODE_H / 2) * scaleY;
    setZoomLevel(clampedZoom);
    setPan({
      x: canvasW / 2 - nodeCenterPxX * clampedZoom,
      y: canvasH / 2 - nodeCenterPxY * clampedZoom,
    });
  };

  const handleSelectAgent = (nodeId: string) => {
    const node = AGENT_GRAPH.find((n) => n.id === nodeId);
    if (!node) return;
    if (selectedAgentId === nodeId && zoomLevel > 1.05) {
      setZoomLevel(1);
      setPan({ x: 0, y: 0 });
      return;
    }
    setSelectedAgentId(nodeId);
    focusNodeAtZoom(nodeId, Math.max(zoomLevel, 1.38));
  };

  const handleZoomIn = () => {
    zoomTowardPoint(zoomLevel * 1.25);
  };

  const handleZoomOut = () => {
    zoomTowardPoint(zoomLevel / 1.25);
  };

  const handleZoomReset = () => {
    setZoomLevel(1);
    setPan({ x: 0, y: 0 });
  };

  const handleFocusSelected = () => {
    focusNodeAtZoom(selectedAgentId, 1.7);
  };

  const handleCanvasWheel = (e: WheelEvent<HTMLDivElement>) => {
    if (!e.ctrlKey && !e.metaKey) return;
    e.preventDefault();
    const rect = canvasRef.current?.getBoundingClientRect();
    const px = rect ? e.clientX - rect.left : undefined;
    const py = rect ? e.clientY - rect.top : undefined;
    const factor = e.deltaY < 0 ? 1.25 : 1 / 1.25;
    zoomTowardPoint(zoomLevel * factor, px, py);
  };

  const handleCanvasMouseDown = (e: MouseEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    const targetEl = e.target as HTMLElement | null;
    if (targetEl?.closest("button, input, select, a")) return;
    dragRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      originPanX: pan.x,
      originPanY: pan.y,
    };
    setIsDragging(true);
  };

  const handleCanvasMouseMove = (e: MouseEvent<HTMLDivElement>) => {
    if (!dragRef.current) return;
    const dx = e.clientX - dragRef.current.startX;
    const dy = e.clientY - dragRef.current.startY;
    setPan({
      x: dragRef.current.originPanX + dx,
      y: dragRef.current.originPanY + dy,
    });
  };

  const handleCanvasMouseUp = () => {
    dragRef.current = null;
    setIsDragging(false);
  };

  const handleCanvasKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const step = 40;
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      setPan((p) => ({ ...p, x: p.x + step }));
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      setPan((p) => ({ ...p, x: p.x - step }));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setPan((p) => ({ ...p, y: p.y + step }));
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setPan((p) => ({ ...p, y: p.y - step }));
    }
  };

  const effectiveBaselineId = useMemo(() => {
    if (baselineScanId && scans.some((s) => s.id === baselineScanId) && baselineScanId !== selectedScanId) {
      return baselineScanId;
    }
    return scans.find((s) => s.id !== selectedScanId)?.id ?? null;
  }, [baselineScanId, scans, selectedScanId]);

  useEffect(() => {
    if (activeTab !== "history" || !selectedScanId || !effectiveBaselineId) return;
    let cancelled = false;
    const run = async () => {
      setCompareLoading(true);
      setCompareError(null);
      try {
        const res = await compareScans(selectedScanId, effectiveBaselineId);
        if (!cancelled) setCompareResult(res);
      } catch (err) {
        if (!cancelled) setCompareError(errorMessage(err));
      } finally {
        if (!cancelled) setCompareLoading(false);
      }
    };
    void run();
    return () => {
      cancelled = true;
    };
  }, [activeTab, selectedScanId, effectiveBaselineId]);

  const svgViewBox = "0 0 830 530";

  const parseHeaderLine = (raw: string): Record<string, string> | undefined => {
    const trimmed = raw.trim();
    if (!trimmed) return undefined;
    const idx = trimmed.indexOf(":");
    if (idx <= 0) return undefined;
    const name = trimmed.slice(0, idx).trim();
    const val = trimmed.slice(idx + 1).trim();
    return name && val ? { [name]: val } : undefined;
  };

  const onStartScan = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedRequestId) return;
    const authReq = approvedRequests.find((r) => r.id === selectedRequestId);
    if (!authReq) return;
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      const authHeaders = parseHeaderLine(primaryAuthHeader);
      const secondaryHeaders = parseHeaderLine(secondaryAuthHeader);
      const hasLoginConfig =
        loginUrl.trim().length > 0 && loginUsername.length > 0 && loginPassword.length > 0;
      const created = await createScan({
        target_id: authReq.target_id,
        authorization_request_id: authReq.id,
        scan_type: scanType,
        ...(scanType === "full"
          ? { crawl_depth: crawlDepth, max_crawl_urls: maxCrawlUrls }
          : {}),
        ...(authHeaders ? { auth_headers: authHeaders } : {}),
        ...(secondaryHeaders ? { secondary_auth_headers: secondaryHeaders } : {}),
        ...(hasLoginConfig
          ? {
              login_config: {
                login_url: loginUrl.trim(),
                username: loginUsername,
                password: loginPassword,
              },
            }
          : {}),
      });
      setScans((prev) => [created, ...prev]);
      setSelectedScanId(created.id);
      setShowNewScan(false);
      setPrimaryAuthHeader("");
      setSecondaryAuthHeader("");
      setLoginUrl("");
      setLoginUsername("");
      setLoginPassword("");
      setShowAuthHeaders(false);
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
              : "Launch and inspect 19-agent execution graphs."}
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
                  <option value="full">Full (19 Agents)</option>
                  <option value="web">Web (Quick Headers)</option>
                </select>
                {scanType === "full" && (
                  <>
                    <select
                      aria-label="Crawl depth"
                      title="Controlled crawl depth (A05)"
                      value={crawlDepth}
                      onChange={(e) => setCrawlDepth(Number(e.target.value))}
                      disabled={creating}
                    >
                      <option value={1}>Depth 1</option>
                      <option value={2}>Depth 2</option>
                      <option value={3}>Depth 3</option>
                      <option value={4}>Depth 4</option>
                      <option value={5}>Depth 5</option>
                    </select>
                    <select
                      aria-label="Max crawl URLs"
                      title="Max crawled URLs (A05)"
                      value={maxCrawlUrls}
                      onChange={(e) => setMaxCrawlUrls(Number(e.target.value))}
                      disabled={creating}
                    >
                      <option value={50}>50 URLs</option>
                      <option value={100}>100 URLs</option>
                      <option value={200}>200 URLs</option>
                      <option value={500}>500 URLs</option>
                    </select>
                  </>
                )}
                <button
                  type="button"
                  className="btn-ghost btn-sm"
                  onClick={() => setShowAuthHeaders((v) => !v)}
                  disabled={creating}
                >
                  {showAuthHeaders ? "Hide auth" : "Auth headers"}
                </button>
                <button type="submit" disabled={creating}>
                  {creating ? "Queueing..." : "Start scan"}
                </button>
                {showAuthHeaders && (
                  <div
                    style={{
                      width: "100%",
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
                      gap: 10,
                      marginTop: 8,
                    }}
                  >
                    <label className="field">
                      <span>Primary auth header (for A05/A17)</span>
                      <input
                        type="password"
                        placeholder="Authorization: Bearer <token>"
                        value={primaryAuthHeader}
                        onChange={(e) => setPrimaryAuthHeader(e.target.value)}
                        disabled={creating}
                      />
                    </label>
                    <label className="field">
                      <span>Secondary user header (optional, for IDOR)</span>
                      <input
                        type="password"
                        placeholder="Authorization: Bearer <userB-token>"
                        value={secondaryAuthHeader}
                        onChange={(e) => setSecondaryAuthHeader(e.target.value)}
                        disabled={creating}
                      />
                    </label>
                    <label className="field">
                      <span>Login URL (optional form login)</span>
                      <input
                        type="url"
                        placeholder="https://app.example.com/login"
                        value={loginUrl}
                        onChange={(e) => setLoginUrl(e.target.value)}
                        disabled={creating}
                      />
                    </label>
                    <label className="field">
                      <span>Login username</span>
                      <input
                        type="text"
                        placeholder="scanner-user"
                        value={loginUsername}
                        onChange={(e) => setLoginUsername(e.target.value)}
                        disabled={creating}
                      />
                    </label>
                    <label className="field">
                      <span>Login password</span>
                      <input
                        type="password"
                        placeholder="••••••••"
                        value={loginPassword}
                        onChange={(e) => setLoginPassword(e.target.value)}
                        disabled={creating}
                      />
                    </label>
                  </div>
                )}
              </>
            ) : (
              <span className="muted">Approve a target in Authorization before launching a scan.</span>
            )}
          </form>
        </div>
      )}

      {notice && <div className="notice" role="status">{notice}</div>}
      {error && <div className="error" role="alert">{error}</div>}

      <SlidingTabs
        tabs={[
          { id: "live", label: "Live execution" },
          { id: "history", label: "History and compare" },
        ]}
        active={activeTab}
        onChange={setActiveTab}
        style={{ marginBottom: 14, width: "fit-content" }}
      />

      {activeTab === "history" ? (
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div key={selectedNode.id} className="card finding-panel-enter">
            <div className="card-title-row">
              <h2>Previous scans and new scan</h2>
              <span className="muted" style={{ fontSize: "0.82rem" }}>
                Comparing baseline against {selectedScan ? selectedScan.id.slice(0, 8) : "—"}
              </span>
            </div>
            {scans.length < 2 ? (
              <div className="empty">Run at least two scans to compare findings over time.</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Scan</th>
                      <th>Date</th>
                      <th>Status</th>
                      <th>Critical</th>
                      <th>High</th>
                      <th>Medium</th>
                      <th>Low / info</th>
                      <th>Total</th>
                      <th>Compare</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scans.map((s) => {
                      const isCurrent = s.id === selectedScanId;
                      const isBaseline = s.id === effectiveBaselineId;
                      const rep = reports.find((r) => r.scan_id === s.id);
                      const sev = rep?.severity_counts ?? {};
                      const lowInfo = (sev.low ?? 0) + (sev.info ?? 0) + (sev.informational ?? 0);
                      return (
                        <tr key={s.id}>
                          <td className="mono">{s.id.slice(0, 8)}</td>
                          <td>{new Date(s.created_at).toLocaleDateString()}</td>
                          <td><StatusBadge label={s.status} /></td>
                          <td>{sev.critical ?? 0}</td>
                          <td>{sev.high ?? 0}</td>
                          <td>{sev.medium ?? 0}</td>
                          <td>{lowInfo}</td>
                          <td><strong>{rep?.findings_count ?? 0}</strong></td>
                          <td>
                            {isCurrent ? (
                              <span className="pill">New scan</span>
                            ) : isBaseline ? (
                              <span className="pill" style={{ borderColor: "var(--brand-color)", color: "var(--brand-color)" }}>
                                Selected
                              </span>
                            ) : (
                              <button
                                type="button"
                                className="btn-ghost btn-sm"
                                onClick={() => setBaselineScanId(s.id)}
                              >
                                Compare
                              </button>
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

          {compareError && <div className="error" role="alert">{compareError}</div>}

          {compareLoading ? (
            <div className="card"><div className="empty">Comparing scans...</div></div>
          ) : compareResult && (
            <>
              <div className="grid3">
                <div className="kpi-card kpi-card-critical">
                  <span className="kpi-value kpi-value-critical">{compareResult.new_count}</span>
                  <span className="kpi-label">New</span>
                </div>
                <div className="kpi-card kpi-card-approved">
                  <span className="kpi-value kpi-value-approved">{compareResult.fixed_count}</span>
                  <span className="kpi-label">Fixed</span>
                </div>
                <div className="kpi-card">
                  <span className="kpi-value">{compareResult.still_open_count}</span>
                  <span className="kpi-label">Still open</span>
                </div>
              </div>

              <div className="grid-2-1">
                <div className="card">
                  <div className="card-title-row">
                    <h2>What changed</h2>
                    {compareResult.items.length > 8 && (
                      <button
                        type="button"
                        className="btn-ghost btn-sm"
                        onClick={() => setShowAllChanges((v) => !v)}
                      >
                        {showAllChanges ? "Show less" : `Show all (${compareResult.items.length})`}
                      </button>
                    )}
                  </div>
                  {compareResult.items.length === 0 ? (
                    <div className="empty">No findings differences between the selected scans.</div>
                  ) : (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Change</th>
                            <th>Finding</th>
                            <th>Severity</th>
                            <th>Baseline</th>
                            <th>New scan</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(showAllChanges ? compareResult.items : compareResult.items.slice(0, 8)).map((item, i) => (
                            <tr key={`${item.title}-${i}`} className="compare-row-enter">
                              <td>
                                <StatusBadge
                                  label={
                                    item.change === "new"
                                      ? "New"
                                      : item.change === "fixed"
                                        ? "Fixed"
                                        : "Still open"
                                  }
                                />
                              </td>
                              <td>{item.title}</td>
                              <td><StatusBadge label={item.severity} /></td>
                              <td>{item.in_baseline ? "Present" : "—"}</td>
                              <td>{item.in_current ? "Present" : "—"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <div className="card">
                  <h2>Severity: before and now</h2>
                  <div style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 12 }}>
                    {(["critical", "high", "medium", "low", "info"] as const).map((sev) => {
                      const before = compareResult.severity_before?.[sev] ?? 0;
                      const now = compareResult.severity_now?.[sev] ?? 0;
                      const maxVal = Math.max(1, before, now);
                      return (
                        <div key={sev} style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.82rem" }}>
                            <span style={{ textTransform: "capitalize" }}>{sev}</span>
                            <span className="mono muted">{before} &rarr; {now}</span>
                          </div>
                          <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                            <div style={{ height: 6, borderRadius: 3, background: "var(--panel-subtle)", overflow: "hidden" }}>
                              <div className="compare-bar-fill" style={{ width: `${(before / maxVal) * 100}%`, height: "100%", background: "var(--muted)" }} />
                            </div>
                            <div style={{ height: 6, borderRadius: 3, background: "var(--panel-subtle)", overflow: "hidden" }}>
                              <div className="compare-bar-fill" style={{ width: `${(now / maxVal) * 100}%`, height: "100%", background: SEV_COLOR[sev] ?? "var(--brand-color)" }} />
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      ) : (
        <>

      <div className="grid5">
        <div className="kpi-card">
          <span className="kpi-label">Agents done</span>
          <span className="kpi-value">
            {doneAgents || scanExecutions.length} / {AGENT_GRAPH.length}
          </span>
        </div>
        <div className="kpi-card kpi-card-critical">
          <span className="kpi-label">Critical</span>
          <span className="kpi-value kpi-value-critical">{criticalCount}</span>
        </div>
        <div className="kpi-card kpi-card-high">
          <span className="kpi-label">High</span>
          <span className="kpi-value kpi-value-high">{highCount}</span>
        </div>
        <div className="kpi-card kpi-card-info">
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
            <SlidingTabs
              tabs={[
                { id: "network", label: "Network" },
                { id: "timeline", label: "Timeline" },
              ]}
              active={viewMode}
              onChange={setViewMode}
            />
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
              <div
                ref={canvasRef}
                tabIndex={0}
                aria-label="Scan execution graph. Drag or use arrow keys to pan, Ctrl or Command plus scroll to zoom."
                className="network-canvas"
                style={{
                  padding: "8px 8px 12px",
                  cursor: isDragging ? "grabbing" : "grab",
                  userSelect: "none",
                }}
                onWheel={handleCanvasWheel}
                onMouseDown={handleCanvasMouseDown}
                onMouseMove={handleCanvasMouseMove}
                onMouseUp={handleCanvasMouseUp}
                onMouseLeave={handleCanvasMouseUp}
                onKeyDown={handleCanvasKeyDown}
              >
                <div style={{ overflow: "hidden", borderRadius: 4 }}>
                  <div
                    style={{
                      transform: `translate3d(${pan.x}px, ${pan.y}px, 0) scale(${zoomLevel})`,
                      transformOrigin: "0 0",
                      transition: isDragging
                        ? "none"
                        : "transform 350ms cubic-bezier(0.25, 0.8, 0.25, 1)",
                      willChange: "transform",
                    }}
                  >
                    <svg
                      viewBox={svgViewBox}
                      style={{
                        width: "100%",
                        height: "100%",
                        display: "block",
                      }}
                    >
                      <defs>
                        <linearGradient id="agentCardGrad" x1="0%" y1="0%" x2="0%" y2="100%">
                          <stop offset="0%" stopColor="var(--panel-elevated)" />
                          <stop offset="100%" stopColor="var(--panel)" />
                        </linearGradient>
                      </defs>
                      {/* Edges */}
                      {AGENT_GRAPH.flatMap((node) =>
                        node.parents.map((pid) => {
                          const parent = AGENT_GRAPH.find((p) => p.id === pid);
                          if (!parent) return null;

                          const nodeStatus = agentStatusMap.get(node.id) ?? "pending";
                          const parentStatus = agentStatusMap.get(pid) ?? "pending";
                          const nodeIdx = AGENT_GRAPH.findIndex((n) => n.id === node.id);
                          const visibleByReplay = replayPct >= ((nodeIdx + 1) / AGENT_GRAPH.length) * 100;
                          if (!visibleByReplay) return null;
                          if (isSelectedScanLive && (parentStatus === "pending" || nodeStatus === "pending")) {
                            return null;
                          }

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
                          const isHoveredEdge =
                            hoveredAgentId !== null &&
                            (pid === hoveredAgentId || node.id === hoveredAgentId);
                          const risk = agentRiskMap.get(node.id) ?? { count: 0, topSev: "none" };
                          const dimmed =
                            (highlightImportant && risk.topSev !== "critical" && risk.topSev !== "high") ||
                            (hoveredAgentId !== null && !isHoveredEdge);
                          const strokeColor =
                            onPath || isHoveredEdge
                              ? "var(--cov-selected-ring)"
                              : dimmed
                                ? "rgba(148,163,184,0.2)"
                                : SEV_COLOR[risk.topSev] ?? "var(--success-color)";

                          const parentExec = execByAgent.get(pid);
                          const metricNum = parentExec?.assets_discovered ?? 0;
                          const badgeText = node.edgeLabel
                            ? metricNum > 0
                              ? `${metricNum} ${node.edgeLabel}`
                              : node.edgeLabel
                            : "";

                          const dashClass = flowPaused
                            ? "flow-edge-animated flow-edge-paused"
                            : onPath || isHoveredEdge
                              ? "flow-edge-animated flow-edge-selected"
                              : nodeStatus === "running"
                                ? "flow-edge-animated flow-edge-running"
                                : "flow-edge-animated";

                          return (
                            <g
                              key={`${pid}-${node.id}`}
                              onClick={() => handleSelectAgent(node.id)}
                              className="edge-fade-enter"
                              style={{
                                cursor: "pointer",
                                opacity: dimmed ? 0.25 : 1,
                                transition: "opacity 200ms ease",
                              }}
                            >
                              <path
                                d={d}
                                fill="none"
                                stroke={strokeColor}
                                strokeWidth={onPath || isHoveredEdge ? 2.5 : 1.5}
                                strokeOpacity={isHoveredEdge ? 0.6 : 0.35}
                                className="edge-path-transition"
                              />
                              <path
                                d={d}
                                fill="none"
                                stroke={strokeColor}
                                strokeWidth={onPath || isHoveredEdge ? 3.5 : 3}
                                className={`edge-path-transition ${dashClass}`}
                              />
                              {badgeText && (
                                <g transform={`translate(${midX}, ${midY})`} className="edge-label-enter">
                                  <rect
                                    x={-34}
                                    y={-10}
                                    width={68}
                                    height={20}
                                    rx={10}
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
                        const isHovered = hoveredAgentId === node.id;
                        const isNeighborOfHovered =
                          hoveredAgentId !== null &&
                          (isHovered ||
                            node.parents.includes(hoveredAgentId) ||
                            Boolean(
                              AGENT_GRAPH.find((h) => h.id === hoveredAgentId)?.parents.includes(
                                node.id,
                              ),
                            ));
                        const visibleByReplay = replayPct >= ((idx + 1) / AGENT_GRAPH.length) * 100;
                        if (!visibleByReplay) return null;
                        if (isSelectedScanLive && liveStatus === "pending") return null;

                        const dimmed =
                          (highlightImportant && risk.topSev !== "critical" && risk.topSev !== "high") ||
                          (hoveredAgentId !== null && !isNeighborOfHovered && !isSelected);
                        const accentColor =
                          liveStatus === "running"
                            ? "var(--info-color)"
                            : liveStatus === "failed"
                              ? "var(--critical-color)"
                              : SEV_COLOR[risk.topSev] ?? "var(--success-color)";
                        const isCritOrHigh =
                          risk.topSev === "critical" || risk.topSev === "high";
                        const hasSubLabel =
                          liveStatus === "running" ||
                          liveStatus === "failed" ||
                          risk.count > 0;
                        const findingLabel =
                          liveStatus === "running"
                            ? "Running"
                            : liveStatus === "failed"
                              ? "Failed"
                              : risk.count === 1
                                ? "1 finding"
                                : `${risk.count} findings`;

                        return (
                          <g
                            key={node.id}
                            transform={`translate(${node.x}, ${node.y})`}
                            onClick={() => handleSelectAgent(node.id)}
                            onMouseEnter={() => setHoveredAgentId(node.id)}
                            onMouseLeave={() =>
                              setHoveredAgentId((prev) => (prev === node.id ? null : prev))
                            }
                            style={{
                              cursor: "pointer",
                              opacity: dimmed ? 0.25 : 1,
                              transition: "opacity 200ms ease",
                            }}
                          >
                            <g
                              className="agent-node-enter"
                              style={{ transformOrigin: `${NODE_W / 2}px ${NODE_H / 2}px` }}
                            >
                              {liveStatus === "running" && (
                                <rect
                                  width={NODE_W}
                                  height={NODE_H}
                                  rx={26}
                                  fill="none"
                                  stroke="var(--info-color)"
                                  strokeWidth={2}
                                  className="agent-running-ripple"
                                  style={{ transformOrigin: `${NODE_W / 2}px ${NODE_H / 2}px` }}
                                />
                              )}
                              <rect
                                width={NODE_W}
                                height={NODE_H}
                                rx={26}
                                fill="url(#agentCardGrad)"
                                stroke={
                                  isSelected || isHovered
                                    ? "var(--cov-selected-ring)"
                                    : isCritOrHigh
                                      ? "var(--critical-color)"
                                      : accentColor
                                }
                                strokeOpacity={
                                  isSelected || isHovered ? 1 : isCritOrHigh ? 0.75 : 0.45
                                }
                                strokeWidth={isSelected ? 3 : isHovered ? 2.25 : 1.25}
                                className="agent-node-surface"
                                style={{
                                  filter: isHovered
                                    ? "drop-shadow(0 4px 12px rgba(56, 189, 248, 0.28))"
                                    : "drop-shadow(0 2px 6px rgba(0, 0, 0, 0.16))",
                                }}
                              />
                              <circle
                                cx={26}
                                cy={NODE_H / 2}
                                r={17}
                                fill={accentColor}
                                fillOpacity={0.14}
                                stroke={accentColor}
                                strokeWidth={1.5}
                                className="agent-node-surface"
                              />
                              <text
                                x={26}
                                y={NODE_H / 2 + 3.5}
                                textAnchor="middle"
                                fontSize="9.5"
                                fontWeight="700"
                                fill={accentColor}
                                className="agent-node-surface"
                              >
                                {node.id}
                              </text>
                              <text
                                x={50}
                                y={hasSubLabel ? 22 : NODE_H / 2 + 4}
                                fontSize="11.5"
                                fontWeight="600"
                                fill="var(--text)"
                              >
                                {node.shortName}
                              </text>
                              {hasSubLabel && (
                                <text
                                  x={50}
                                  y={36}
                                  fontSize="9.5"
                                  fill="var(--muted)"
                                >
                                  {findingLabel}
                                </text>
                              )}
                            </g>
                          </g>
                        );
                      })}
                    </svg>
                  </div>
                </div>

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
                    <span><span className="legend-dot" style={{ background: "var(--critical-color)", borderRadius: 2 }} /> Critical</span>
                    <span><span className="legend-dot" style={{ background: "var(--high-color)", borderRadius: 2 }} /> High</span>
                    <span><span className="legend-dot" style={{ background: "var(--medium-color)", borderRadius: 2 }} /> Medium</span>
                    <span><span className="legend-dot" style={{ background: "var(--info-color)", borderRadius: 2 }} /> Low or info</span>
                    <span><span className="legend-dot" style={{ background: "var(--success-color)", borderRadius: 2 }} /> Done</span>
                    <span className="muted">Select an agent or a flow line.</span>
                  </div>
                  <div className="toolbar" style={{ gap: 6 }}>
                    <button
                      type="button"
                      className="btn-ghost btn-sm"
                      onClick={() => setFlowPaused((p) => !p)}
                    >
                      {flowPaused ? "Resume flow" : "Pause flow"}
                    </button>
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
                    <button
                      type="button"
                      className="btn-ghost btn-sm"
                      onClick={handleFocusSelected}
                      title="Focus selected agent"
                    >
                      Focus selected
                    </button>
                  </div>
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
          <div key={selectedNode.id} className="card finding-panel-enter">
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
              onClick={() =>
                navigate(selectedScan ? `/findings?scan=${selectedScan.id}` : "/findings")
              }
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
                    onClick={() =>
                      navigate(
                        selectedScan
                          ? `/findings?finding=${f.id}&scan=${selectedScan.id}`
                          : `/findings?finding=${f.id}`,
                      )
                    }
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
      )}
    </>
  );
}
