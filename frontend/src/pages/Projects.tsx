import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { createProject, deleteProject, listProjects, updateProject, USE_MOCK } from "../api/projects";
import { listTargets } from "../api/targets";
import { listScans } from "../api/scans";
import { listFindings } from "../api/findings";
import type { Finding, Project, ProjectStatus, Scan, Target } from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

const STATUSES: ProjectStatus[] = ["active", "inactive", "archived"];

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong.";
}

export default function Projects() {
  const navigate = useNavigate();
  const [projects, setProjects] = useState<Project[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [showCreate, setShowCreate] = useState(false);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [creating, setCreating] = useState(false);

  const fetchAll = useCallback(async () => {
    const [projectList, scanList, findingList] = await Promise.all([
      listProjects(),
      listScans().catch(() => [] as Scan[]),
      listFindings().catch(() => [] as Finding[]),
    ]);
    const targetLists = await Promise.all(
      projectList.map((p) => listTargets(p.id).catch(() => [] as Target[])),
    );
    return { projectList, targets: targetLists.flat(), scanList, findingList };
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchAll();
      setProjects(data.projectList);
      setTargets(data.targets);
      setScans(data.scanList);
      setFindings(data.findingList);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [fetchAll]);

  useEffect(() => {
    let cancelled = false;
    fetchAll()
      .then((data) => {
        if (cancelled) return;
        setProjects(data.projectList);
        setTargets(data.targets);
        setScans(data.scanList);
        setFindings(data.findingList);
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
  }, [fetchAll]);

  const filteredProjects = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return projects;
    return projects.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        (p.description ?? "").toLowerCase().includes(q),
    );
  }, [projects, search]);

  const countsByProject = useMemo(() => {
    const map = new Map<string, { targetCount: number; scanCount: number }>();
    for (const p of projects) {
      const pTargets = targets.filter((t) => t.project_id === p.id);
      const targetIds = new Set(pTargets.map((t) => t.id));
      const pScans = scans.filter((s) => targetIds.has(s.target_id));
      map.set(p.id, { targetCount: pTargets.length, scanCount: pScans.length });
    }
    return map;
  }, [projects, targets, scans]);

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
      setNotice(`Project "${created.name}" created.`);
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
    if (!window.confirm(`Delete project "${project.name}"? This cannot be undone.`)) return;
    setError(null);
    setNotice(null);
    try {
      await deleteProject(project.id);
      setProjects((prev) => prev.filter((p) => p.id !== project.id));
      setNotice(`Project "${project.name}" deleted.`);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const activeCount = projects.filter((p) => p.status === "active").length;
  const openFindings = findings.filter(
    (f) => (f.status ?? "new") !== "accepted" && (f.status ?? "new") !== "false_positive",
  ).length;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Projects</h1>
        </div>
        <div className="page-actions">
          <ThemeToggle />
          <button
            type="button"
            className="btn-primary"
            onClick={() => setShowCreate((v) => !v)}
          >
            New project
          </button>
        </div>
      </div>

      <div className="grid3">
        <div className="kpi-card">
          <span className="kpi-label">Active projects</span>
          <span className="kpi-value">{activeCount}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Targets</span>
          <span className="kpi-value">{targets.length}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Open findings</span>
          <span className="kpi-value kpi-value-critical">{openFindings}</span>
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
          <h2>New project</h2>
          <form className="toolbar" onSubmit={onCreate}>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Project name"
              maxLength={150}
              required
              style={{ minWidth: 200, flex: 1 }}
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
          {USE_MOCK && <p className="muted" style={{ margin: "8px 0 0" }}>Sample mode: local only.</p>}
        </div>
      )}

      <div className="card">
        <div className="card-title-row">
          <h2>All projects</h2>
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search projects"
            aria-label="Search projects"
            style={{ width: 220 }}
          />
        </div>

        {loading ? (
          <div className="empty">Loading projects...</div>
        ) : filteredProjects.length === 0 ? (
          <div className="empty">No projects found.</div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Description</th>
                  <th>Targets</th>
                  <th>Scans</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredProjects.map((p) => {
                  const st = countsByProject.get(p.id) ?? { targetCount: 0, scanCount: 0 };
                  return (
                    <tr key={p.id}>
                      <td><strong>{p.name}</strong></td>
                      <td className="muted">{p.description ?? "—"}</td>
                      <td>{st.targetCount}</td>
                      <td>{st.scanCount}</td>
                      <td>
                        <div className="toolbar" style={{ gap: 6 }}>
                          <StatusBadge label={p.status} />
                          <select
                            value={p.status}
                            onChange={(e) => void onStatusChange(p, e.target.value as ProjectStatus)}
                            aria-label={`Status of ${p.name}`}
                            style={{ padding: "2px 6px", fontSize: "0.75rem" }}
                          >
                            {STATUSES.map((s) => (
                              <option key={s} value={s}>
                                {s}
                              </option>
                            ))}
                          </select>
                        </div>
                      </td>
                      <td className="muted mono">{p.created_at.slice(0, 10)}</td>
                      <td>
                        <div className="toolbar" style={{ gap: 8 }}>
                          <button
                            type="button"
                            className="btn-ghost btn-sm"
                            onClick={() => navigate(`/targets?project=${p.id}`)}
                          >
                            Open
                          </button>
                          <button
                            type="button"
                            className="btn-danger btn-sm"
                            onClick={() => void onDelete(p)}
                          >
                            Delete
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
    </>
  );
}
