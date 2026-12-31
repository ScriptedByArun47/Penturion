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
  const [selectedId, setSelectedId] = useState<string | null>(null);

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
    const map = new Map<string, { targetCount: number; scanCount: number; findingCount: number }>();
    for (const p of projects) {
      const pTargets = targets.filter((t) => t.project_id === p.id);
      const targetIds = new Set(pTargets.map((t) => t.id));
      const pScans = scans.filter((s) => targetIds.has(s.target_id));
      const scanIds = new Set(pScans.map((s) => s.id));
      const pFindings = findings.filter((f) => scanIds.has(f.scan_id));
      map.set(p.id, {
        targetCount: pTargets.length,
        scanCount: pScans.length,
        findingCount: pFindings.length,
      });
    }
    return map;
  }, [projects, targets, scans, findings]);

  const selectedProject = useMemo(
    () => filteredProjects.find((p) => p.id === selectedId) ?? filteredProjects[0] ?? null,
    [filteredProjects, selectedId],
  );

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
          <p className="page-subtitle">Group targets, scans and reports</p>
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

      <div className="grid3" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
        <div className="kpi-card kpi-card-info">
          <span className="kpi-value">{projects.length}</span>
          <span className="kpi-label">Projects</span>
        </div>
        <div className="kpi-card kpi-card-approved">
          <span className="kpi-value kpi-value-approved">{activeCount}</span>
          <span className="kpi-label">Active</span>
        </div>
        <div className="kpi-card kpi-card-info">
          <span className="kpi-value">{targets.length}</span>
          <span className="kpi-label">Targets</span>
        </div>
        <div className="kpi-card kpi-card-critical">
          <span className="kpi-value kpi-value-critical">{openFindings}</span>
          <span className="kpi-label">Open findings</span>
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

      <div className="grid-2-1">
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
                    <th>Targets</th>
                    <th>Scans</th>
                    <th>Findings</th>
                    <th>Status</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredProjects.map((p) => {
                    const st = countsByProject.get(p.id) ?? { targetCount: 0, scanCount: 0, findingCount: 0 };
                    const isSelected = selectedProject?.id === p.id;
                    return (
                      <tr
                        key={p.id}
                        className={isSelected ? "row-selected" : undefined}
                        onClick={() => setSelectedId(p.id)}
                        style={{ cursor: "pointer" }}
                      >
                        <td>
                          <strong style={{ color: isSelected ? "var(--brand-color)" : undefined }}>{p.name}</strong>
                        </td>
                        <td>{st.targetCount}</td>
                        <td>{st.scanCount}</td>
                        <td>{st.findingCount}</td>
                        <td><StatusBadge label={p.status} /></td>
                        <td className="muted mono" style={{ whiteSpace: "nowrap" }}>{p.created_at.slice(0, 10)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          {!selectedProject ? (
            <div className="empty">Select a project to inspect details.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div className="card-title-row" style={{ marginBottom: 0 }}>
                <h2>{selectedProject.name}</h2>
                <StatusBadge label={selectedProject.status} />
              </div>
              <p className="muted" style={{ margin: 0 }}>
                {selectedProject.description ?? "No description provided."}
              </p>
              <div style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: "0.86rem" }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <span className="muted">Targets</span>
                  <strong>{countsByProject.get(selectedProject.id)?.targetCount ?? 0}</strong>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <span className="muted">Scans</span>
                  <strong>{countsByProject.get(selectedProject.id)?.scanCount ?? 0}</strong>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <span className="muted">Open findings</span>
                  <strong>{countsByProject.get(selectedProject.id)?.findingCount ?? 0}</strong>
                </div>
              </div>
              <div className="toolbar" style={{ gap: 8 }}>
                <button
                  type="button"
                  className="btn-primary btn-sm"
                  onClick={() => navigate(`/targets?project=${selectedProject.id}`)}
                >
                  Open targets
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-sm"
                  onClick={() => navigate("/reports")}
                >
                  Reports
                </button>
                <select
                  value={selectedProject.status}
                  onChange={(e) => void onStatusChange(selectedProject, e.target.value as ProjectStatus)}
                  aria-label={`Status of ${selectedProject.name}`}
                  style={{ padding: "5px 8px", fontSize: "0.78rem" }}
                >
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="btn-danger btn-sm"
                  onClick={() => void onDelete(selectedProject)}
                >
                  Delete
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
