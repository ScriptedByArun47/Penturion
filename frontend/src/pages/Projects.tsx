import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { createProject, deleteProject, listProjects, updateProject, USE_MOCK } from "../api/projects";
import { listTargets } from "../api/targets";
import { listScans } from "../api/scans";
import { listFindings } from "../api/findings";
import { listAuthorizationRequests } from "../api/authorization";
import type { AuthorizationRequest, Finding, Project, ProjectStatus, Scan, Target } from "../types";
import StatusBadge from "../components/common/StatusBadge";

const STATUSES: ProjectStatus[] = ["active", "inactive", "archived"];

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong.";
}

function daysUntil(iso?: string | null): number | null {
  if (!iso) return null;
  const diff = new Date(iso).getTime() - Date.now();
  return Math.max(0, Math.ceil(diff / (1000 * 60 * 60 * 24)));
}

export default function Projects() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState<Project[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [requests, setRequests] = useState<AuthorizationRequest[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [showCreate, setShowCreate] = useState(false);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [projectList, scanList, findingList, requestList] = await Promise.all([
        listProjects(),
        listScans().catch(() => [] as Scan[]),
        listFindings().catch(() => [] as Finding[]),
        listAuthorizationRequests().catch(() => [] as AuthorizationRequest[]),
      ]);
      const targetLists = await Promise.all(
        projectList.map((p) => listTargets(p.id).catch(() => [] as Target[])),
      );
      setProjects(projectList);
      setTargets(targetLists.flat());
      setScans(scanList);
      setFindings(findingList);
      setRequests(requestList);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const filteredProjects = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return projects;
    return projects.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        (p.description ?? "").toLowerCase().includes(q),
    );
  }, [projects, search]);

  const statsByProject = useMemo(() => {
    const map = new Map<
      string,
      { targetCount: number; scanCount: number; findingCount: number; daysLeft: number | null }
    >();
    for (const p of projects) {
      const pTargets = targets.filter((t) => t.project_id === p.id);
      const targetIds = new Set(pTargets.map((t) => t.id));
      const pScans = scans.filter((s) => targetIds.has(s.target_id));
      const scanIds = new Set(pScans.map((s) => s.id));
      const pFindings = findings.filter((f) => scanIds.has(f.scan_id));
      const pRequests = requests.filter(
        (r) => targetIds.has(r.target_id) && r.status === "approved" && r.expires_at,
      );
      const daysLeft = pRequests
        .map((r) => daysUntil(r.expires_at))
        .filter((d): d is number => d !== null)
        .sort((a, b) => a - b)[0] ?? null;

      map.set(p.id, {
        targetCount: pTargets.length,
        scanCount: pScans.length,
        findingCount: pFindings.length,
        daysLeft,
      });
    }
    return map;
  }, [projects, targets, scans, findings, requests]);

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      const created = await createProject({
        name: name.trim(),
        description: description.trim() || null,
      });
      setProjects((prev) => [...prev, created]);
      setName("");
      setDescription("");
      setShowCreate(false);
      setNotice(`Engagement "${created.name}" created.`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const onStatusChange = async (project: Project, status: ProjectStatus) => {
    setError(null);
    setNotice(null);
    try {
      const updated = await updateProject(project.id, { status });
      setProjects((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
      setNotice(`"${updated.name}" is now ${updated.status}.`);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const onDelete = async (project: Project) => {
    if (!window.confirm(`Delete engagement "${project.name}"? This cannot be undone.`)) return;
    setError(null);
    setNotice(null);
    try {
      await deleteProject(project.id);
      setProjects((prev) => prev.filter((p) => p.id !== project.id));
      setNotice(`Engagement "${project.name}" deleted.`);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Engagements</h1>
        </div>
        <div className="page-actions">
          <input
            type="text"
            className="input-pill"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search"
            aria-label="Search engagements"
            style={{ width: 200 }}
          />
          <button
            type="button"
            className="btn-primary"
            onClick={() => setShowCreate((v) => !v)}
          >
            New engagement
          </button>
        </div>
      </div>

      {notice && <div className="notice" role="status">{notice}</div>}
      {error && (
        <div className="error" role="alert">
          {error}
          <button type="button" className="btn-ghost btn-sm" onClick={() => void load()}>
            Retry
          </button>
        </div>
      )}

      {showCreate && (
        <div className="card">
          <h2>New engagement</h2>
          <form className="toolbar" onSubmit={onCreate}>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Client or engagement name"
              maxLength={150}
              required
              style={{ minWidth: 220, flex: 1 }}
            />
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Description (optional)"
              maxLength={5000}
              style={{ minWidth: 240, flex: 2 }}
            />
            <button type="submit" disabled={creating}>
              {creating ? "Creating..." : "Create project"}
            </button>
            <button type="button" className="btn-ghost" onClick={() => setShowCreate(false)}>
              Cancel
            </button>
          </form>
          {USE_MOCK && (
            <p className="muted" style={{ margin: "10px 0 0" }}>
              Sample mode: changes are kept in memory only.
            </p>
          )}
        </div>
      )}

      {loading ? (
        <div className="card">
          <div className="empty">Loading engagements...</div>
        </div>
      ) : (
        <>
          {filteredProjects.map((p) => {
            const st = statsByProject.get(p.id) ?? {
              targetCount: 0,
              scanCount: 0,
              findingCount: 0,
              daysLeft: null,
            };
            return (
              <div key={p.id} className="card">
                <div className="card-title-row" style={{ marginBottom: 0 }}>
                  <div>
                    <div style={{ fontWeight: 700, fontSize: "1.05rem" }}>{p.name}</div>
                    <div className="muted" style={{ marginTop: 2 }}>
                      {p.description ? `${p.description} · ` : ""}started {p.created_at.slice(0, 10)}
                    </div>
                  </div>
                  <div className="toolbar" style={{ gap: 8 }}>
                    <StatusBadge label={p.status} />
                    <select
                      value={p.status}
                      onChange={(e) => void onStatusChange(p, e.target.value as ProjectStatus)}
                      aria-label={`Status of ${p.name}`}
                      style={{ padding: "4px 10px", fontSize: "0.8rem", borderRadius: 9999 }}
                    >
                      {STATUSES.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div className="engagement-stats">
                  <div>
                    <div className="stat-value">{st.targetCount}</div>
                    <div className="stat-label">Targets</div>
                  </div>
                  <div>
                    <div className="stat-value">{st.scanCount}</div>
                    <div className="stat-label">Scans</div>
                  </div>
                  <div>
                    <div className="stat-value">{st.findingCount}</div>
                    <div className="stat-label">Open findings</div>
                  </div>
                  <div>
                    <div className="stat-value">{st.daysLeft ?? "—"}</div>
                    <div className="stat-label">Days of permission left</div>
                  </div>
                  <div className="toolbar" style={{ gap: 8, justifyContent: "flex-end" }}>
                    <button
                      type="button"
                      className="btn-primary"
                      onClick={() => navigate(`/targets?project=${p.id}`)}
                    >
                      Open
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-sm"
                      onClick={() => void onDelete(p)}
                    >
                      Delete
                    </button>
                  </div>
                </div>
              </div>
            );
          })}

          {filteredProjects.length === 0 && (
            <div className="card">
              <div className="empty">No engagements match your search.</div>
            </div>
          )}

          <div className="card card-dashed">
            <h2 style={{ marginBottom: 6 }}>Plan the next engagement</h2>
            <p className="muted" style={{ margin: "0 0 16px" }}>
              Name the client, list targets and attach written permission.
            </p>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => setShowCreate(true)}
            >
              Create project
            </button>
          </div>
        </>
      )}
    </>
  );
}
