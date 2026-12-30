import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { listProjects } from "../api/projects";
import { createTarget, deleteTarget, listTargets } from "../api/targets";
import { listAuthorizationRequests } from "../api/authorization";
import { listScans } from "../api/scans";
import { listFindings } from "../api/findings";
import type { AuthorizationRequest, Finding, Project, Scan, Target, TargetType } from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

const TYPES: { value: TargetType; label: string }[] = [
  { value: "domain", label: "Domain" },
  { value: "ip", label: "IP" },
  { value: "url", label: "URL" },
];

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong.";
}

export default function Targets() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedProjectId = searchParams.get("project");

  const [projects, setProjects] = useState<Project[]>([]);
  const [projectId, setProjectId] = useState("");
  const [targets, setTargets] = useState<Target[]>([]);
  const [requests, setRequests] = useState<AuthorizationRequest[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);

  const [selectedTargetId, setSelectedTargetId] = useState<string | null>(null);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [loadingTargets, setLoadingTargets] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [value, setValue] = useState("");
  const [targetType, setTargetType] = useState<TargetType>("domain");
  const [notes, setNotes] = useState("");
  const [authHeader, setAuthHeader] = useState("");
  const [showAuthHeader, setShowAuthHeader] = useState(false);
  const [inScopeText, setInScopeText] = useState("");
  const [outScopeText, setOutScopeText] = useState("");
  const [searchTargets, setSearchTargets] = useState("");
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    let cancelled = false;
    Promise.all([
      listProjects(),
      listAuthorizationRequests().catch(() => [] as AuthorizationRequest[]),
      listScans().catch(() => [] as Scan[]),
      listFindings().catch(() => [] as Finding[]),
    ])
      .then(([list, reqs, scanList, findingList]) => {
        if (cancelled) return;
        setProjects(list);
        setRequests(reqs);
        setScans(scanList);
        setFindings(findingList);
        if (list.length > 0) {
          const match = requestedProjectId && list.some((p) => p.id === requestedProjectId);
          setProjectId(match ? requestedProjectId! : list[0].id);
        }
      })
      .catch((err) => !cancelled && setError(errorMessage(err)))
      .finally(() => !cancelled && setLoadingProjects(false));
    return () => {
      cancelled = true;
    };
  }, [requestedProjectId]);

  useEffect(() => {
    if (!projectId) return;
    let cancelled = false;
    listTargets(projectId)
      .then((list) => {
        if (cancelled) return;
        setTargets(list);
        setSelectedTargetId((prev) =>
          prev && list.some((t) => t.id === prev) ? prev : list[0]?.id ?? null,
        );
      })
      .catch((err) => !cancelled && setError(errorMessage(err)))
      .finally(() => !cancelled && setLoadingTargets(false));
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  const findingsCountByTarget = useMemo(() => {
    const scanTargetMap = new Map(scans.map((s) => [s.id, s.target_id]));
    const counts = new Map<string, number>();
    for (const f of findings) {
      const tid = scanTargetMap.get(f.scan_id);
      if (tid) counts.set(tid, (counts.get(tid) ?? 0) + 1);
    }
    return counts;
  }, [scans, findings]);

  const authByTarget = useMemo(() => {
    const map = new Map<string, AuthorizationRequest>();
    for (const r of requests) {
      if (!map.has(r.target_id) || r.status === "approved") {
        map.set(r.target_id, r);
      }
    }
    return map;
  }, [requests]);

  const selectedTarget = useMemo(
    () => targets.find((t) => t.id === selectedTargetId) ?? targets[0] ?? null,
    [targets, selectedTargetId],
  );

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!value.trim() || !projectId) return;
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      let parsedAuth: Record<string, string> | null = null;
      if (authHeader.trim()) {
        const idx = authHeader.indexOf(":");
        if (idx > 0) {
          const k = authHeader.slice(0, idx).trim();
          const v = authHeader.slice(idx + 1).trim();
          if (k && v) parsedAuth = { [k]: v };
        } else {
          parsedAuth = { Cookie: authHeader.trim() };
        }
      }
      const created = await createTarget(projectId, {
        value: value.trim(),
        target_type: targetType,
        notes: notes.trim() || null,
        auth_headers: parsedAuth,
      });
      setTargets((prev) => [...prev, created]);
      setSelectedTargetId(created.id);
      setValue("");
      setNotes("");
      setAuthHeader("");
      setNotice(`Target "${created.value}" added.`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const onDelete = async (target: Target) => {
    if (!window.confirm(`Delete target "${target.value}"?`)) return;
    setError(null);
    setNotice(null);
    try {
      await deleteTarget(target.id);
      setTargets((prev) => prev.filter((t) => t.id !== target.id));
      setNotice(`Target "${target.value}" removed.`);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  if (loadingProjects) {
    return (
      <div className="card">
        <div className="empty">Loading targets...</div>
      </div>
    );
  }

  if (projects.length === 0) {
    return (
      <div className="card">
        {error && <div className="error" role="alert">{error}</div>}
        <div className="empty">Create a project first, then add targets to it.</div>
      </div>
    );
  }

  const selectedAuth = selectedTarget ? authByTarget.get(selectedTarget.id) : undefined;
  const approvedCount = targets.filter((t) => t.authorization_status === "approved").length;
  const pendingCount = targets.filter((t) => t.authorization_status === "pending").length;
  const blockedCount = targets.filter(
    (t) => t.authorization_status === "rejected" || t.authorization_status === "revoked",
  ).length;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Targets</h1>
          <p className="page-subtitle">Define what may be tested before you request permission</p>
        </div>
        <div className="page-actions">
          <select
            value={projectId}
            onChange={(e) => {
              setLoadingTargets(true);
              setError(null);
              setProjectId(e.target.value);
              setSearchParams({ project: e.target.value });
            }}
            aria-label="Select project"
          >
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
          <ThemeToggle />
        </div>
      </div>

      <div className="grid3" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
        <div className="kpi-card">
          <span className="kpi-value">{targets.length}</span>
          <span className="kpi-label">Targets</span>
        </div>
        <div className="kpi-card kpi-card-approved">
          <span className="kpi-value kpi-value-approved">{approvedCount}</span>
          <span className="kpi-label">Ready to scan</span>
        </div>
        <div className="kpi-card kpi-card-medium">
          <span className="kpi-value kpi-value-medium">{pendingCount}</span>
          <span className="kpi-label">Waiting for reviewer</span>
        </div>
        <div className="kpi-card kpi-card-critical">
          <span className="kpi-value kpi-value-critical">{blockedCount}</span>
          <span className="kpi-label">Blocked</span>
        </div>
      </div>

      <div className="card">
        <div className="card-title-row">
          <h2>Add target</h2>
          <span className="muted" style={{ fontSize: "0.78rem" }}>* required</span>
        </div>
        <form onSubmit={onCreate} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="grid3" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
            <label className="field">
              <span>Target *</span>
              <input
                value={value}
                onChange={(e) => setValue(e.target.value)}
                placeholder="example.com"
                maxLength={253}
                required
              />
            </label>
            <label className="field">
              <span>Type</span>
              <select
                value={targetType}
                onChange={(e) => setTargetType(e.target.value as TargetType)}
                aria-label="Target type"
              >
                {TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Notes</span>
              <input
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Optional"
                maxLength={5000}
              />
            </label>
            <label className="field">
              <span>Auth header</span>
              <div style={{ display: "flex", gap: 6 }}>
                <input
                  type={showAuthHeader ? "text" : "password"}
                  value={authHeader}
                  onChange={(e) => setAuthHeader(e.target.value)}
                  placeholder="Cookie: sid=... or Authorization"
                  maxLength={2000}
                  style={{ flex: 1, minWidth: 0 }}
                />
                <button
                  type="button"
                  className="btn-ghost btn-sm"
                  onClick={() => setShowAuthHeader((v) => !v)}
                >
                  {showAuthHeader ? "Hide" : "Show"}
                </button>
              </div>
            </label>
          </div>
          <div className="grid2">
            <label className="field">
              <span>In scope (one per line)</span>
              <textarea
                rows={3}
                value={inScopeText}
                onChange={(e) => setInScopeText(e.target.value)}
                placeholder={"example.com\n*.example.com\n203.0.113.0/24"}
              />
              <span className="muted" style={{ fontSize: "0.75rem" }}>
                Leave empty to use only the target.
              </span>
            </label>
            <label className="field">
              <span>Out of scope (one per line)</span>
              <textarea
                rows={3}
                value={outScopeText}
                onChange={(e) => setOutScopeText(e.target.value)}
                placeholder={"admin.example.com\nhttps://example.com/logout"}
              />
              <span className="muted" style={{ fontSize: "0.75rem" }}>
                Exclusions always win over in-scope rules.
              </span>
            </label>
          </div>
          <div style={{ display: "flex", justifyContent: "flex-end" }}>
            <button type="submit" disabled={creating}>
              {creating ? "Adding..." : "Add target"}
            </button>
          </div>
        </form>
      </div>

      {notice && <div className="notice" role="status">{notice}</div>}
      {error && <div className="error" role="alert">{error}</div>}

      <div className="grid-2-1">
        <div className="card">
          <div className="card-title-row">
            <h2>Target list</h2>
            <input
              type="text"
              value={searchTargets}
              onChange={(e) => setSearchTargets(e.target.value)}
              placeholder="Search targets"
              aria-label="Search targets"
              style={{ width: 200 }}
            />
          </div>
          {loadingTargets ? (
            <div className="empty">Loading targets...</div>
          ) : targets.length === 0 ? (
            <div className="empty">No targets in this project yet.</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Type</th>
                    <th>Authorization</th>
                    <th>Findings</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {targets
                    .filter((t) =>
                      !searchTargets.trim() ||
                      t.value.toLowerCase().includes(searchTargets.trim().toLowerCase()),
                    )
                    .map((t) => {
                    const approved = t.authorization_status === "approved";
                    const isSelected = selectedTarget?.id === t.id;
                    return (
                      <tr
                        key={t.id}
                        className={isSelected ? "row-selected" : undefined}
                        onClick={() => setSelectedTargetId(t.id)}
                        style={{ cursor: "pointer" }}
                      >
                        <td>
                          <div className="toolbar" style={{ gap: 6 }}>
                            <strong>{t.value}</strong>
                            {t.has_auth_headers && <StatusBadge label="Auth" />}
                          </div>
                        </td>
                        <td style={{ textTransform: "capitalize" }}>{t.target_type}</td>
                        <td><StatusBadge label={t.authorization_status} /></td>
                        <td>{findingsCountByTarget.get(t.id) ?? 0}</td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <div className="toolbar" style={{ gap: 6 }}>
                            {approved ? (
                              <button
                                type="button"
                                className="btn-primary btn-sm"
                                onClick={() => navigate(`/scans?target=${t.id}`)}
                              >
                                Scan
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="btn-ghost btn-sm"
                                onClick={() => navigate(`/authorization?target=${t.id}`)}
                              >
                                Review
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn-danger btn-sm"
                              onClick={() => void onDelete(t)}
                            >
                              Remove
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <h2>Scope: {selectedTarget ? selectedTarget.value : "—"}</h2>
          {!selectedTarget ? (
            <div className="empty">Select a target to inspect its scope.</div>
          ) : (
            <>
              <div className="code-box" style={{ marginBottom: 12 }}>
                {selectedAuth?.requested_scope || selectedTarget.notes || selectedTarget.value}
              </div>
              <p className="muted" style={{ margin: "0 0 14px" }}>
                {selectedAuth?.expires_at
                  ? `Permission ends ${selectedAuth.expires_at.slice(0, 10)}`
                  : `Authorization status: ${selectedTarget.authorization_status}`}
              </p>
              {selectedTarget.authorization_status === "approved" ? (
                <button
                  type="button"
                  className="btn-primary btn-block"
                  onClick={() => navigate(`/scans?target=${selectedTarget.id}`)}
                >
                  Start scan
                </button>
              ) : (
                <button
                  type="button"
                  className="btn-ghost btn-block"
                  onClick={() => navigate(`/authorization?target=${selectedTarget.id}`)}
                >
                  Request authorization
                </button>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}
