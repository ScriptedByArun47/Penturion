import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { listProjects } from "../api/projects";
import { createTarget, deleteTarget, listTargets } from "../api/targets";
import { listAuthorizationRequests } from "../api/authorization";
import type { AuthorizationRequest, Project, Target, TargetType } from "../types";
import StatusBadge from "../components/common/StatusBadge";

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
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [loadingTargets, setLoadingTargets] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [value, setValue] = useState("");
  const [targetType, setTargetType] = useState<TargetType>("domain");
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    let cancelled = false;
    Promise.all([listProjects(), listAuthorizationRequests().catch(() => [] as AuthorizationRequest[])])
      .then(([list, reqs]) => {
        if (cancelled) return;
        setProjects(list);
        setRequests(reqs);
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
    setLoadingTargets(true);
    setError(null);
    listTargets(projectId)
      .then((list) => !cancelled && setTargets(list))
      .catch((err) => !cancelled && setError(errorMessage(err)))
      .finally(() => !cancelled && setLoadingTargets(false));
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  const activeProject = useMemo(
    () => projects.find((p) => p.id === projectId),
    [projects, projectId],
  );

  const expiryByTarget = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of requests) {
      if (r.status === "approved" && r.expires_at) {
        map.set(r.target_id, r.expires_at.slice(0, 10));
      }
    }
    return map;
  }, [requests]);

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!value.trim() || !projectId) return;
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      const created = await createTarget(projectId, {
        value: value.trim(),
        target_type: targetType,
        notes: null,
      });
      setTargets((prev) => [...prev, created]);
      setValue("");
      setNotice(`Target "${created.value}" added with status ${created.authorization_status}.`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const onDelete = async (target: Target) => {
    if (!window.confirm(`Remove target "${target.value}"? This cannot be undone.`)) return;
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
        <div className="empty">Create an engagement first, then add targets to it.</div>
      </div>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">
            Targets in {activeProject?.name ?? "Engagement"}
          </h1>
        </div>
        {projects.length > 1 && (
          <div className="page-actions">
            <select
              value={projectId}
              onChange={(e) => {
                setProjectId(e.target.value);
                setSearchParams({ project: e.target.value });
              }}
              aria-label="Select engagement"
              style={{ borderRadius: 9999 }}
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      <div className="card" style={{ padding: "14px 18px" }}>
        <form className="toolbar" onSubmit={onCreate} style={{ flexWrap: "nowrap" }}>
          <input
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="Paste a domain, IP or URL"
            maxLength={253}
            required
            style={{ flex: 1, minWidth: 200 }}
          />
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
          <button type="submit" disabled={creating}>
            {creating ? "Adding..." : "Add target"}
          </button>
        </form>
      </div>

      {notice && <div className="notice" role="status">{notice}</div>}
      {error && <div className="error" role="alert">{error}</div>}

      {loadingTargets ? (
        <div className="card">
          <div className="empty">Loading targets...</div>
        </div>
      ) : targets.length === 0 ? (
        <div className="card">
          <div className="empty">No targets in this engagement yet. Paste one above to begin.</div>
        </div>
      ) : (
        <div className="grid2">
          {targets.map((t) => {
            const approved = t.authorization_status === "approved";
            const expiry = expiryByTarget.get(t.id);
            return (
              <div key={t.id} className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                <div className="card-title-row" style={{ marginBottom: 0 }}>
                  <div style={{ fontWeight: 700, fontSize: "1.05rem" }}>{t.value}</div>
                  <StatusBadge label={t.authorization_status} />
                </div>

                {approved ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    {t.notes && (
                      <div className="mono" style={{ whiteSpace: "pre-line", color: "var(--text-secondary)" }}>
                        {t.notes}
                      </div>
                    )}
                    <div className="muted">
                      {expiry ? `Permission ends ${expiry}` : `Added ${t.created_at.slice(0, 10)}`}
                    </div>
                  </div>
                ) : (
                  <div className="muted">
                    {t.notes ?? "Scanning is locked until a reviewer approves this target."}
                  </div>
                )}

                <div className="toolbar" style={{ marginTop: "auto", paddingTop: 4 }}>
                  {approved ? (
                    <button
                      type="button"
                      className="btn-primary"
                      onClick={() => navigate(`/scans?target=${t.id}`)}
                    >
                      Scan
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn-ghost"
                      onClick={() => navigate(`/authorization?target=${t.id}`)}
                    >
                      Open request
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn-ghost"
                    onClick={() => void onDelete(t)}
                  >
                    Remove
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
