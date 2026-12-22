import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { createScan, getScan, listScans } from "../api/scans";
import { listFindings } from "../api/findings";
import { listProjects } from "../api/projects";
import { listTargets } from "../api/targets";
import { listAuthorizationRequests } from "../api/authorization";
import type { AuthorizationRequest, Finding, Project, Scan, Target } from "../types";
import DataTable from "../components/common/DataTable";
import StatusBadge from "../components/common/StatusBadge";

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong.";
}

export default function Scans() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [requests, setRequests] = useState<AuthorizationRequest[]>([]);

  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [selectedRequestId, setSelectedRequestId] = useState<string>("");
  const [scanType, setScanType] = useState<"web" | "full">("web");

  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
  const [scanFindings, setScanFindings] = useState<Finding[]>([]);
  const [loadingDetail, setLoadingDetail] = useState(false);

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
      setProjects(projectList);
      setTargets(allTargets);
      setRequests(requestList);

      const approved = requestList.filter((r) => r.status === "approved");
      setSelectedRequestId((prev) =>
        prev && approved.some((r) => r.id === prev) ? prev : approved[0]?.id ?? "",
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  // Poll every 5s while any scan is queued or running.
  const hasActiveScan = useMemo(
    () => scans.some((s) => s.status === "queued" || s.status === "running"),
    [scans],
  );

  useEffect(() => {
    if (!hasActiveScan) return;
    const timer = window.setInterval(() => {
      void listScans()
        .then((updated) => setScans(updated))
        .catch(() => {
          /* ignore transient polling errors */
        });
    }, 5000);
    return () => window.clearInterval(timer);
  }, [hasActiveScan]);

  const approvedRequests = useMemo(() => {
    return requests.filter((r) => r.status === "approved");
  }, [requests]);

  const targetMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const t of targets) {
      const proj = projects.find((p) => p.id === t.project_id)?.name ?? "unknown project";
      map.set(t.id, `${t.value} (${proj})`);
    }
    return map;
  }, [targets, projects]);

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
      setNotice(`Scan successfully queued (ID: ${newScan.id.slice(0, 8)}).`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const onViewDetails = async (scanId: string) => {
    setLoadingDetail(true);
    setError(null);
    try {
      const [detail, findings] = await Promise.all([
        getScan(scanId),
        listFindings(scanId),
      ]);
      setSelectedScan(detail);
      setScanFindings(findings);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoadingDetail(false);
    }
  };

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading scans...</div>
      </div>
    );
  }

  return (
    <>
      <div className="card">
        <div className="toolbar" style={{ justifyContent: "space-between" }}>
          <h2 style={{ margin: 0 }}>Authorized Scans</h2>
          {hasActiveScan && <span className="pill">Auto-refreshing active scans</span>}
        </div>

        <form className="toolbar" onSubmit={onStartScan}>
          {approvedRequests.length > 0 ? (
            <>
              <select
                value={selectedRequestId}
                onChange={(e) => setSelectedRequestId(e.target.value)}
                aria-label="Approved authorization target"
                disabled={creating}
              >
                {approvedRequests.map((req) => (
                  <option key={req.id} value={req.id}>
                    Target: {targetMap.get(req.target_id) ?? req.target_id} — Scope: {req.requested_scope}
                  </option>
                ))}
              </select>
              <select
                value={scanType}
                onChange={(e) => setScanType(e.target.value as "web" | "full")}
                aria-label="Scan type"
                disabled={creating}
              >
                <option value="web">Web (Quick Headers)</option>
                <option value="full">Full (All 16 Agents)</option>
              </select>
              <button type="submit" disabled={creating || !selectedRequestId}>
                {creating ? "Queueing..." : "Start scan"}
              </button>
            </>
          ) : (
            <span className="muted">
              No approved authorizations available. Authorize a target before launching a scan.
            </span>
          )}
        </form>

        {notice && <div className="notice" role="status">{notice}</div>}
        {error && <div className="error" role="alert">{error}</div>}

        <DataTable
          rows={scans}
          columns={[
            { header: "ID", render: (s) => s.id.slice(0, 8) },
            { header: "Target", render: (s) => targetMap.get(s.target_id) ?? s.target_id },
            { header: "Type", render: (s) => s.scan_type },
            { header: "Status", render: (s) => <StatusBadge label={s.status} /> },
            {
              header: "Created",
              render: (s) => (s.created_at ? s.created_at.slice(0, 16).replace("T", " ") : "-"),
            },
            {
              header: "Started",
              render: (s) => (s.started_at ? s.started_at.slice(0, 16).replace("T", " ") : "-"),
            },
            {
              header: "Completed",
              render: (s) => (s.completed_at ? s.completed_at.slice(0, 16).replace("T", " ") : "-"),
            },
            {
              header: "Error",
              render: (s) => s.error_message ?? "-",
            },
            {
              header: "",
              render: (s) => (
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => void onViewDetails(s.id)}
                >
                  Details
                </button>
              ),
            },
          ]}
        />
      </div>

      {(loadingDetail || selectedScan) && (
        <div className="card">
          <div className="toolbar" style={{ justifyContent: "space-between" }}>
            <h2 style={{ margin: 0 }}>
              {selectedScan ? `Scan Details (${selectedScan.id.slice(0, 8)})` : "Loading scan details..."}
            </h2>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => {
                setSelectedScan(null);
                setScanFindings([]);
              }}
            >
              Close
            </button>
          </div>

          {selectedScan && (
            <>
              <p className="muted">
                Target: {targetMap.get(selectedScan.target_id) ?? selectedScan.target_id} | Status:{" "}
                <StatusBadge label={selectedScan.status} /> | Findings: {scanFindings.length}
              </p>

              <DataTable
                rows={scanFindings}
                columns={[
                  { header: "Scanner", render: (f) => f.scanner_name },
                  { header: "Title", render: (f) => f.title },
                  { header: "Severity", render: (f) => <StatusBadge label={f.severity} /> },
                  {
                    header: "CVSS",
                    render: (f) =>
                      f.cvss_score !== null && f.cvss_score !== undefined
                        ? f.cvss_score.toFixed(1)
                        : "-",
                  },
                  { header: "Remediation", render: (f) => f.remediation || "-" },
                ]}
              />
            </>
          )}
        </div>
      )}
    </>
  );
}
