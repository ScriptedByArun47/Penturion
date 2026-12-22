import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { listProjects } from "../api/projects";
import { listTargets } from "../api/targets";
import { listAuthorizationRequests } from "../api/authorization";
import { listScans } from "../api/scans";
import { listFindings } from "../api/findings";
import { mockDashboard as sample } from "../data/mockData";
import type { AuthorizationRequest, Finding, Project, Scan, Target } from "../types";
import StatusBadge from "../components/common/StatusBadge";

function daysUntil(iso?: string | null): number | null {
  if (!iso) return null;
  const diff = new Date(iso).getTime() - Date.now();
  return Math.max(0, Math.ceil(diff / (1000 * 60 * 60 * 24)));
}

export default function Overview() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState<Project[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [requests, setRequests] = useState<AuthorizationRequest[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [projectList, requestList, scanList, findingList] = await Promise.all([
          listProjects(),
          listAuthorizationRequests(),
          listScans().catch(() => [] as Scan[]),
          listFindings().catch(() => [] as Finding[]),
        ]);
        const targetLists = await Promise.all(
          projectList.map((p) => listTargets(p.id).catch(() => [] as Target[])),
        );
        if (cancelled) return;
        setProjects(projectList);
        setTargets(targetLists.flat());
        setRequests(requestList);
        setScans(scanList);
        setFindings(findingList);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load dashboard.");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const targetMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const t of targets) {
      map.set(t.id, t.value);
    }
    return map;
  }, [targets]);

  const severityCounts = useMemo(() => {
    const count = (sev: string) =>
      findings.filter((f) => f.severity.toLowerCase() === sev).length;
    if (findings.length === 0) {
      const sampleCount = (name: string) =>
        sample.severity.find((s) => s.name === name)?.value ?? 0;
      return {
        critical: sampleCount("Critical"),
        high: sampleCount("High"),
        medium: sampleCount("Medium"),
        lowAndInfo: sampleCount("Low") + sampleCount("Informational"),
        total: sample.findings,
        isSample: true,
      };
    }
    const critical = count("critical");
    const high = count("high");
    const medium = count("medium");
    const lowAndInfo = count("low") + count("informational");
    return {
      critical,
      high,
      medium,
      lowAndInfo,
      total: findings.length,
      isSample: false,
    };
  }, [findings]);

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading overview...</div>
      </div>
    );
  }

  const activeProject = projects.find((p) => p.status === "active") ?? projects[0];
  const primaryTarget = targets[0];
  const approvedRequests = requests.filter((r) => r.status === "approved");
  const pendingRequests = requests.filter((r) => r.status === "pending");
  const nextExpiry = approvedRequests
    .map((r) => daysUntil(r.expires_at))
    .filter((d): d is number => d !== null)
    .sort((a, b) => a - b)[0];

  const latestScanDate = scans[0]?.created_at?.slice(0, 10);

  const step1Done = targets.length > 0;
  const step2Done = approvedRequests.length > 0 && pendingRequests.length === 0;
  const step3Done = scans.length > 0;
  const currentStep = !step1Done ? 1 : !step2Done && approvedRequests.length === 0 ? 2 : !step3Done ? 3 : 4;

  const priorityFindings = [...findings]
    .sort((a, b) => {
      const order = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
      const ra = order[a.severity.toLowerCase() as keyof typeof order] ?? 5;
      const rb = order[b.severity.toLowerCase() as keyof typeof order] ?? 5;
      return ra - rb;
    })
    .slice(0, 3);

  const subtitleParts = [
    activeProject ? `${activeProject.name} engagement` : "No active engagement",
    primaryTarget?.value,
    nextExpiry !== undefined ? `permission ends in ${nextExpiry} days` : null,
  ].filter(Boolean);

  const headline =
    severityCounts.critical > 0 && !severityCounts.isSample
      ? `${severityCounts.critical} critical ${severityCounts.critical === 1 ? "issue needs" : "issues need"} a fix`
      : findings.length > 0
        ? `${findings.length} open ${findings.length === 1 ? "finding" : "findings"} to review`
        : "Security workflow overview";

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{headline}</h1>
          <p className="page-subtitle">{subtitleParts.join(" · ")}</p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn-primary" onClick={() => navigate("/scans")}>
            Start a scan
          </button>
        </div>
      </div>

      {error && <div className="error" role="alert">{error}</div>}

      <div className="grid4">
        <button
          type="button"
          className={`step-card${currentStep === 1 ? " step-card-active" : ""}`}
          onClick={() => navigate("/targets")}
        >
          <span className={`step-pill ${step1Done ? "badge-done" : "badge-now"}`}>
            {step1Done ? "Step 1 done" : "Step 1 now"}
          </span>
          <div className="step-title">Add targets</div>
          <div className="step-meta">
            {targets.length} {targets.length === 1 ? "target" : "targets"}
            {activeProject ? ` in ${activeProject.name}` : ""}
          </div>
        </button>

        <button
          type="button"
          className={`step-card${currentStep === 2 ? " step-card-active" : ""}`}
          onClick={() => navigate("/authorization")}
        >
          <span
            className={`step-pill ${
              step2Done ? "badge-done" : pendingRequests.length > 0 ? "badge-waiting" : "badge-now"
            }`}
          >
            {step2Done
              ? "Step 2 done"
              : pendingRequests.length > 0
                ? "Step 2 waiting"
                : "Step 2 now"}
          </span>
          <div className="step-title">Authorize</div>
          <div className="step-meta">
            {approvedRequests.length} approved, {pendingRequests.length} pending
          </div>
        </button>

        <button
          type="button"
          className={`step-card${currentStep === 3 ? " step-card-active" : ""}`}
          onClick={() => navigate("/scans")}
        >
          <span className={`step-pill ${step3Done ? "badge-done" : "badge-now"}`}>
            {step3Done ? "Step 3 done" : "Step 3 now"}
          </span>
          <div className="step-title">Scan</div>
          <div className="step-meta">
            {latestScanDate ? `Last run ${latestScanDate}` : "No scans yet"}
          </div>
        </button>

        <button
          type="button"
          className={`step-card${currentStep === 4 ? " step-card-active" : ""}`}
          onClick={() => navigate("/findings")}
        >
          <span className={`step-pill ${currentStep === 4 ? "badge-now" : "badge-not-started"}`}>
            {currentStep === 4 ? "Step 4 now" : "Step 4"}
          </span>
          <div className="step-title">Triage and report</div>
          <div className="step-meta">
            {findings.length} {findings.length === 1 ? "finding" : "findings"} open
          </div>
        </button>
      </div>

      <div className="grid-2-1">
        <div className="card">
          <h2>Your action queue</h2>
          {priorityFindings.length === 0 && pendingRequests.length === 0 ? (
            <div className="empty">
              Everything is clear. Add targets or run a scan to populate your action queue.
            </div>
          ) : (
            <div className="list-rows">
              {priorityFindings.map((f) => (
                <div key={f.id} className="list-row">
                  <div className="list-row-left">
                    <StatusBadge label={f.severity} />
                    <span className="list-row-title">{f.title}</span>
                  </div>
                  <button
                    type="button"
                    className="btn-ghost btn-sm"
                    onClick={() => navigate("/findings")}
                  >
                    Triage
                  </button>
                </div>
              ))}
              {pendingRequests.slice(0, 3).map((r) => (
                <div key={r.id} className="list-row">
                  <div className="list-row-left">
                    <StatusBadge label="Approval" />
                    <span className="list-row-title">
                      {targetMap.get(r.target_id) ?? r.target_id} is waiting for review
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn-ghost btn-sm"
                    onClick={() => navigate("/authorization")}
                  >
                    Review
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title-row">
            <h2>Severity</h2>
            {severityCounts.isSample && <span className="pill">Sample</span>}
          </div>
          <div className="severity-row">
            <StatusBadge label="Critical" />
            <span className="severity-count">{severityCounts.critical}</span>
          </div>
          <div className="severity-row">
            <StatusBadge label="High" />
            <span className="severity-count">{severityCounts.high}</span>
          </div>
          <div className="severity-row">
            <StatusBadge label="Medium" />
            <span className="severity-count">{severityCounts.medium}</span>
          </div>
          <div className="severity-row">
            <StatusBadge label="Low and info" />
            <span className="severity-count">{severityCounts.lowAndInfo}</span>
          </div>
        </div>
      </div>
    </>
  );
}
