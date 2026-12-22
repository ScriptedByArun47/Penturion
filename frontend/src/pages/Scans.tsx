import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { createScan, getScan, listScanExecutions, listScans } from "../api/scans";
import { listFindings } from "../api/findings";
import { listProjects } from "../api/projects";
import { listTargets } from "../api/targets";
import { listAuthorizationRequests } from "../api/authorization";
import type { AgentExecution, AuthorizationRequest, Finding, Scan, Target } from "../types";
import StatusBadge from "../components/common/StatusBadge";

const AGENTS: { id: string; label: string; fullName: string }[] = [
  { id: "A01", label: "A01 Subdomains", fullName: "Subdomain discovery" },
  { id: "A02", label: "A02 DNS", fullName: "DNS enumeration" },
  { id: "A03", label: "A03 Live hosts", fullName: "Live host discovery" },
  { id: "A04", label: "A04 Ports", fullName: "Port scanning" },
  { id: "A05", label: "A05 Crawl", fullName: "Web crawling" },
  { id: "A06", label: "A06 Tech", fullName: "Tech fingerprinting" },
  { id: "A07", label: "A07 Directories", fullName: "Directory discovery" },
  { id: "A11", label: "A11 Headers", fullName: "Security headers" },
  { id: "A12", label: "A12 TLS", fullName: "TLS configuration" },
  { id: "A16", label: "A16 Methods", fullName: "HTTP methods" },
  { id: "A08", label: "A08 Files", fullName: "Sensitive files" },
  { id: "A09", label: "A09 JavaScript", fullName: "JS discovery" },
  { id: "A13", label: "A13 CVE", fullName: "CVE detection" },
  { id: "A14", label: "A14 Disclosure", fullName: "Info disclosure" },
  { id: "A15", label: "A15 Cookies", fullName: "Cookie security" },
  { id: "A10", label: "A10 Secrets", fullName: "Secret analysis" },
];

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong.";
}

function formatClock(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(mins).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
}

export default function Scans() {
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

  const [selectedRequestId, setSelectedRequestId] = useState<string>("");
  const [scanType, setScanType] = useState<"web" | "full">("full");

  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
  const [scanFindings, setScanFindings] = useState<Finding[]>([]);
  const [scanExecutions, setScanExecutions] = useState<AgentExecution[]>([]);
  const [selectedAgentId, setSelectedAgentId] = useState<string>("A04");
  const [replayPct, setReplayPct] = useState<number>(100);
  const [replaying, setReplaying] = useState<boolean>(false);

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

      setSelectedScanId((prev) => {
        if (prev && scanList.some((s) => s.id === prev)) return prev;
        return scanList[0]?.id ?? null;
      });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [requestedTargetId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  // Load details for the currently selected scan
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

  // Poll every 5s while any scan is queued or running
  const hasActiveScan = useMemo(
    () => scans.some((s) => s.status === "queued" || s.status === "running"),
    [scans],
  );

  useEffect(() => {
    if (!hasActiveScan) return;
    const timer = window.setInterval(() => {
      void listScans()
        .then((updated) => setScans(updated))
        .catch(() => {});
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

  // Replay animation
  useEffect(() => {
    if (!replaying) return;
    const timer = window.setInterval(() => {
      setReplayPct((prev) => {
        if (prev >= 100) {
          setReplaying(false);
          return 100;
        }
        return Math.min(100, prev + 5);
      });
    }, 120);
    return () => window.clearInterval(timer);
  }, [replaying]);

  const approvedRequests = useMemo(
    () => requests.filter((r) => r.status === "approved"),
    [requests],
  );

  const targetValueMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const t of targets) {
      map.set(t.id, t.value);
    }
    return map;
  }, [targets]);

  const onStartScan = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedRequestId) return;
    const authReq = approvedRequests.find((r) => r.id === selectedRequestId);
    if (!authReq) {
      setError("Please select a valid approved authorization.");
      return;
    }

    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      const newScan = await createScan({
        target_id: authReq.target_id,
        authorization_request_id: authReq.id,
        scan_type: scanType,
      });
      setScans((prev) => [newScan, ...prev]);
      setSelectedScanId(newScan.id);
      setShowNewScan(false);
      setNotice(`Scan queued (${newScan.id.slice(0, 8)}).`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const execByAgent = useMemo(() => {
    const map = new Map<string, AgentExecution>();
    for (const ex of scanExecutions) {
      map.set(ex.agent_id, ex);
    }
    return map;
  }, [scanExecutions]);

  const timelineMeta = useMemo(() => {
    const startedTimes = scanExecutions
      .map((e) => (e.started_at ? new Date(e.started_at).getTime() : null))
      .filter((t): t is number => t !== null);
    const completedTimes = scanExecutions
      .map((e) => (e.completed_at ? new Date(e.completed_at).getTime() : null))
      .filter((t): t is number => t !== null);

    const scanStart = selectedScan?.started_at
      ? new Date(selectedScan.started_at).getTime()
      : startedTimes.length > 0
        ? Math.min(...startedTimes)
        : 0;
    const scanEnd = selectedScan?.completed_at
      ? new Date(selectedScan.completed_at).getTime()
      : completedTimes.length > 0
        ? Math.max(...completedTimes)
        : scanStart + 102000;

    const totalMs = Math.max(1000, scanEnd - scanStart);
    return {
      scanStart,
      totalMs,
      totalSec: Math.round(totalMs / 1000),
    };
  }, [scanExecutions, selectedScan]);

  const selectedAgent = AGENTS.find((a) => a.id === selectedAgentId) ?? AGENTS[0];
  const selectedAgentExec = execByAgent.get(selectedAgent.id);

  const completedCount = scanExecutions.filter((e) => e.status === "completed").length;
  const currentElapsedSec = Math.round((timelineMeta.totalSec * replayPct) / 100);
  const currentTargetName = selectedScan
    ? targetValueMap.get(selectedScan.target_id) ?? selectedScan.target_id
    : null;

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading scans...</div>
      </div>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">
            {selectedScan
              ? `${selectedScan.status === "running" ? "Scanning" : "Scan"} ${currentTargetName}`
              : "Scans"}
          </h1>
          <p className="page-subtitle">
            {selectedScan
              ? `${selectedScan.id.slice(0, 8)} · ${
                  selectedScan.scan_type === "full" ? "Full profile" : "Web profile"
                } · ${completedCount || scanExecutions.length} of 16 agents · ${formatClock(
                  timelineMeta.totalSec,
                )}`
              : "Launch and monitor authorized 16-agent security scans."}
          </p>
        </div>
        <div className="page-actions">
          {scans.length > 1 && (
            <select
              value={selectedScanId ?? ""}
              onChange={(e) => setSelectedScanId(e.target.value)}
              aria-label="Select scan"
              style={{ borderRadius: 9999 }}
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {targetValueMap.get(s.target_id) ?? s.target_id} ({s.id.slice(0, 8)} · {s.status})
                </option>
              ))}
            </select>
          )}
          <button
            type="button"
            className={showNewScan ? "btn-ghost" : "btn-primary"}
            onClick={() => setShowNewScan((v) => !v)}
          >
            {showNewScan ? "Close form" : "New scan"}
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
                  aria-label="Approved authorization target"
                  disabled={creating}
                  style={{ flex: 1, minWidth: 240 }}
                >
                  {approvedRequests.map((req) => (
                    <option key={req.id} value={req.id}>
                      {targetValueMap.get(req.target_id) ?? req.target_id} — {req.requested_scope}
                    </option>
                  ))}
                </select>
                <select
                  value={scanType}
                  onChange={(e) => setScanType(e.target.value as "web" | "full")}
                  aria-label="Scan profile"
                  disabled={creating}
                >
                  <option value="full">Full profile (All 16 Agents)</option>
                  <option value="web">Web profile (Quick Headers)</option>
                </select>
                <button type="submit" disabled={creating || !selectedRequestId}>
                  {creating ? "Queueing..." : "Start scan"}
                </button>
              </>
            ) : (
              <span className="muted">
                No approved authorizations available. Approve a target in Authorization first.
              </span>
            )}
          </form>
        </div>
      )}

      {notice && <div className="notice" role="status">{notice}</div>}
      {error && <div className="error" role="alert">{error}</div>}

      {!selectedScan ? (
        <div className="card">
          <div className="empty">No scans yet. Click "New scan" to launch your first scan.</div>
        </div>
      ) : (
        <div className="grid-2-1">
          <div className="card">
            <div className="card-title-row">
              <h2>Agent timeline</h2>
              <div className="toolbar" style={{ gap: 6 }}>
                <StatusBadge label="Done" />
                <StatusBadge label="Running" />
                <StatusBadge label="Not started" />
              </div>
            </div>

            <div className="gantt-controls">
              <button
                type="button"
                className="btn-primary btn-sm"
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
                className="gantt-scrubber"
                aria-label="Replay timeline"
              />
              <span className="mono muted">{formatClock(currentElapsedSec)}</span>
            </div>

            <div className="gantt-rows">
              {AGENTS.map((agent, idx) => {
                const ex = execByAgent.get(agent.id);
                const status = ex?.status ?? "pending";
                let leftPct = (idx * 5) % 65;
                let widthPct = status === "pending" ? 0 : 14;

                if (ex?.started_at && timelineMeta.scanStart) {
                  const startOffset = new Date(ex.started_at).getTime() - timelineMeta.scanStart;
                  leftPct = Math.max(0, Math.min(88, (startOffset / timelineMeta.totalMs) * 100));
                  const dur = ex.duration_ms ?? 8000;
                  widthPct = Math.max(4, Math.min(100 - leftPct, (dur / timelineMeta.totalMs) * 100));
                } else if (status === "completed") {
                  widthPct = 14 + (idx % 3) * 6;
                } else if (status === "running") {
                  widthPct = 18;
                }

                const visibleWidth =
                  replayPct < leftPct
                    ? 0
                    : Math.min(widthPct, Math.max(0, replayPct - leftPct));

                const isSelected = selectedAgentId === agent.id;

                return (
                  <div
                    key={agent.id}
                    className={`gantt-row${isSelected ? " gantt-row-selected" : ""}`}
                    onClick={() => setSelectedAgentId(agent.id)}
                  >
                    <span className="gantt-label">{agent.label}</span>
                    <div className="gantt-track">
                      {visibleWidth > 0 && (
                        <div
                          className={`gantt-bar gantt-bar-${status}`}
                          style={{
                            left: `${leftPct}%`,
                            width: `${visibleWidth}%`,
                          }}
                        />
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="gantt-axis">
              <span />
              <div className="gantt-axis-labels">
                <span>00:00</span>
                <span>{formatClock(Math.round(timelineMeta.totalSec / 2))}</span>
                <span>{formatClock(timelineMeta.totalSec)}</span>
              </div>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
            <div className="card">
              <h2>
                {selectedAgent.id} {selectedAgent.fullName}
              </h2>
              <div className="kv-row" style={{ padding: "8px 0" }}>
                <span className="kv-label">Status</span>
                <span className="kv-value" style={{ textTransform: "capitalize" }}>
                  {selectedAgentExec?.status === "completed"
                    ? "Done"
                    : selectedAgentExec?.status ?? "Not started"}
                </span>
              </div>
              <div className="kv-row" style={{ padding: "8px 0" }}>
                <span className="kv-label">Started</span>
                <span className="kv-value mono">
                  {selectedAgentExec?.started_at
                    ? selectedAgentExec.started_at.slice(11, 19)
                    : "—"}
                </span>
              </div>
              <div className="kv-row" style={{ padding: "8px 0", borderBottom: 0 }}>
                <span className="kv-label">Duration</span>
                <span className="kv-value mono">
                  {selectedAgentExec?.duration_ms
                    ? `${Math.round(selectedAgentExec.duration_ms / 1000)}s`
                    : "—"}
                </span>
              </div>
              <p className="muted" style={{ margin: "12px 0 0" }}>
                {selectedAgentExec
                  ? `Discovered ${selectedAgentExec.assets_discovered} assets and ${selectedAgentExec.findings_count} findings.`
                  : "Select an agent row to inspect execution details."}
              </p>
            </div>

            <div className="card">
              <h2>Found by {formatClock(currentElapsedSec)}</h2>
              {scanFindings.length === 0 ? (
                <div className="empty" style={{ padding: "12px 0" }}>
                  No findings recorded for this scan yet.
                </div>
              ) : (
                <div className="list-rows">
                  {scanFindings.slice(0, 6).map((f) => (
                    <div key={f.id} className="list-row" style={{ padding: "10px 0" }}>
                      <div className="list-row-left">
                        <StatusBadge label={f.severity} />
                        <span className="list-row-title">{f.title}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
