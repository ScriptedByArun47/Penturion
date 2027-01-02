import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { listAdminScans, listScanHandoffs } from "../../api/admin";
import ThemeToggle from "../../components/common/ThemeToggle";
import type { AdminHandoffItem, AdminScanSummary } from "../../types";

const GRAPH_POSITIONS: Record<string, { x: number; y: number }> = {
  A01: { x: 70, y: 120 },
  A02: { x: 70, y: 200 },
  A03: { x: 70, y: 280 },
  A04: { x: 260, y: 60 },
  A05: { x: 260, y: 150 },
  A06: { x: 260, y: 230 },
  A07: { x: 260, y: 310 },
  A11: { x: 260, y: 390 },
  A12: { x: 260, y: 460 },
  A16: { x: 260, y: 530 },
  A08: { x: 500, y: 90 },
  A09: { x: 500, y: 170 },
  A10: { x: 710, y: 170 },
  A13: { x: 500, y: 250 },
  A14: { x: 500, y: 320 },
  A15: { x: 500, y: 390 },
  A17: { x: 710, y: 60 },
  A18: { x: 710, y: 260 },
  A19: { x: 710, y: 350 },
};

export default function DataFlow() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialScanId = searchParams.get("scanId") ?? "";

  const [scans, setScans] = useState<AdminScanSummary[]>([]);
  const [selectedScanId, setSelectedScanId] = useState(initialScanId);
  const [handoffs, setHandoffs] = useState<AdminHandoffItem[]>([]);
  const [selectedHandoff, setSelectedHandoff] = useState<AdminHandoffItem | null>(null);
  const [zoom, setZoom] = useState(1);
  const [paused, setPaused] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await listAdminScans(1, 50);
        if (cancelled) return;
        setScans(res.items);
        if (!selectedScanId && res.items.length > 0) {
          setSelectedScanId(res.items[0].id);
        }
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load scans.");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  useEffect(() => {
    if (!selectedScanId) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    (async () => {
      try {
        const res = await listScanHandoffs(selectedScanId, 1, 200);
        if (cancelled) return;
        setHandoffs(res.items);
        setSelectedHandoff(res.items[0] ?? null);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load handoffs.");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  const activeScan = scans.find((s) => s.id === selectedScanId);

  const uniqueAgents = useMemo(() => {
    const ids = new Set<string>();
    handoffs.forEach((h) => {
      ids.add(h.source_agent);
      ids.add(h.target_agent);
    });
    return Array.from(ids);
  }, [handoffs]);

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <header className="page-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <h1 style={{ margin: 0 }}>Data flow</h1>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            {activeScan
              ? `Data shared between agents · scan ${activeScan.id.slice(0, 8)} · ${activeScan.target_value}`
              : "Data shared between agents"}
          </p>
        </div>
        <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
          <select
            aria-label="Select scan"
            value={selectedScanId}
            onChange={(e) => {
              setSelectedScanId(e.target.value);
              setSearchParams({ scanId: e.target.value });
            }}
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                {s.id.slice(0, 8)} · {s.target_value} ({s.status})
              </option>
            ))}
          </select>
          <ThemeToggle />
        </div>
      </header>

      {error && <div className="error" role="alert">{error}</div>}

      {loading ? (
        <div className="card">
          <div className="empty">Loading data flow...</div>
        </div>
      ) : handoffs.length === 0 ? (
        <div className="card">
          <div className="empty">No agent handoffs recorded for this scan yet.</div>
        </div>
      ) : (
        <>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 320px", gap: 16, alignItems: "start" }}>
            <section className="card" style={{ display: "grid", gap: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <strong>What passes between agents</strong>
                <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                  <button type="button" className="btn-ghost btn-sm" onClick={() => setPaused((p) => !p)}>
                    {paused ? "Resume flow" : "Pause flow"}
                  </button>
                  <button type="button" className="btn-ghost btn-sm" onClick={() => setZoom((z) => Math.max(0.5, z - 0.15))}>
                    -
                  </button>
                  <span className="muted" style={{ fontSize: "0.78rem" }}>{Math.round(zoom * 100)}%</span>
                  <button type="button" className="btn-ghost btn-sm" onClick={() => setZoom((z) => Math.min(2, z + 0.15))}>
                    +
                  </button>
                  <button type="button" className="btn-ghost btn-sm" onClick={() => setZoom(1)}>
                    Fit
                  </button>
                </div>
              </div>

              <div
                style={{
                  overflow: "auto",
                  border: "1px solid var(--border)",
                  borderRadius: 8,
                  padding: 8,
                  minHeight: 420,
                }}
              >
                <svg
                  width={840 * zoom}
                  height={580 * zoom}
                  viewBox="0 0 840 580"
                  style={{ display: "block" }}
                >
                  {handoffs.map((h) => {
                    const p1 = GRAPH_POSITIONS[h.source_agent] ?? { x: 100, y: 100 };
                    const p2 = GRAPH_POSITIONS[h.target_agent] ?? { x: 400, y: 100 };
                    const isSelected = selectedHandoff?.id === h.id;
                    const mx = (p1.x + p2.x) / 2;
                    const my = (p1.y + p2.y) / 2;
                    return (
                      <g
                        key={h.id}
                        style={{ cursor: "pointer" }}
                        onClick={() => setSelectedHandoff(h)}
                      >
                        <line
                          x1={p1.x + 48}
                          y1={p1.y}
                          x2={p2.x - 48}
                          y2={p2.y}
                          stroke={isSelected ? "#d99b52" : "#6f967d"}
                          strokeWidth={isSelected ? 2.5 : 1.5}
                          strokeDasharray={paused ? undefined : "5 8"}
                        />
                        <rect
                          x={mx - 36}
                          y={my - 11}
                          width={72}
                          height={20}
                          rx={4}
                          fill={isSelected ? "#d99b52" : "#1f241f"}
                          stroke="var(--border)"
                        />
                        <text
                          x={mx}
                          y={my + 3}
                          textAnchor="middle"
                          fontSize="10"
                          fill="#f4f4f0"
                        >
                          {h.item_count} items
                        </text>
                      </g>
                    );
                  })}

                  {uniqueAgents.map((agentId) => {
                    const pos = GRAPH_POSITIONS[agentId] ?? { x: 200, y: 200 };
                    const highlighted =
                      selectedHandoff?.source_agent === agentId ||
                      selectedHandoff?.target_agent === agentId;
                    return (
                      <g key={agentId}>
                        <rect
                          x={pos.x - 48}
                          y={pos.y - 16}
                          width={96}
                          height={32}
                          rx={16}
                          fill="#1b1f1b"
                          stroke={highlighted ? "#d99b52" : "#6f967d"}
                          strokeWidth={highlighted ? 2 : 1.2}
                        />
                        <text
                          x={pos.x}
                          y={pos.y + 4}
                          textAnchor="middle"
                          fontSize="12"
                          fontWeight="600"
                          fill="#f4f4f0"
                        >
                          {agentId}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
              <div className="muted" style={{ fontSize: "0.78rem" }}>
                Click a line or data label to see the payload.
              </div>
            </section>

            <aside className="card" style={{ display: "grid", gap: 10 }}>
              {selectedHandoff ? (
                <>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <strong>
                      {selectedHandoff.source_agent} → {selectedHandoff.target_agent}
                    </strong>
                    <span className="muted" style={{ fontSize: "0.78rem" }}>
                      {new Date(selectedHandoff.created_at).toLocaleTimeString()}
                    </span>
                  </div>
                  <div style={{ fontSize: "0.84rem", display: "grid", gap: 4 }}>
                    <div>
                      <span className="muted">Source: </span>
                      {selectedHandoff.source_agent} {selectedHandoff.source_agent_name}
                    </div>
                    <div>
                      <span className="muted">Target: </span>
                      {selectedHandoff.target_agent} {selectedHandoff.target_agent_name}
                    </div>
                    <div>
                      <span className="muted">Data type: </span>
                      {selectedHandoff.data_type}
                    </div>
                    <div>
                      <span className="muted">Sent: </span>
                      {selectedHandoff.item_count} items
                    </div>
                  </div>
                  <pre
                    style={{
                      margin: 0,
                      padding: 10,
                      borderRadius: 8,
                      border: "1px solid var(--border)",
                      background: "var(--surface-2, rgba(0,0,0,0.22))",
                      fontFamily: "var(--font-mono, monospace)",
                      fontSize: "0.78rem",
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-word",
                      maxHeight: 260,
                      overflowY: "auto",
                    }}
                  >
                    {selectedHandoff.payload || "(empty payload)"}
                    {selectedHandoff.payload_truncated ? "\n[TRUNCATED]" : ""}
                  </pre>
                  <button
                    type="button"
                    className="btn-ghost btn-sm"
                    onClick={() =>
                      navigate(
                        `/admin/inspector?scanId=${encodeURIComponent(selectedScanId)}&agentId=${encodeURIComponent(selectedHandoff.target_agent)}`,
                      )
                    }
                  >
                    Open agent inspector
                  </button>
                </>
              ) : (
                <div className="empty">Select a handoff to inspect its payload.</div>
              )}
            </aside>
          </div>

          <section className="card">
            <h2 style={{ margin: "0 0 12px", fontSize: "1rem" }}>All hand-offs</h2>
            <div style={{ overflowX: "auto" }}>
              <table className="table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>From</th>
                    <th>To</th>
                    <th>Data type</th>
                    <th>Amount</th>
                  </tr>
                </thead>
                <tbody>
                  {handoffs.map((h) => (
                    <tr
                      key={h.id}
                      onClick={() => setSelectedHandoff(h)}
                      style={{
                        cursor: "pointer",
                        background:
                          selectedHandoff?.id === h.id
                            ? "var(--surface-2, rgba(255,255,255,0.04))"
                            : undefined,
                      }}
                    >
                      <td>{new Date(h.created_at).toLocaleTimeString()}</td>
                      <td>
                        {h.source_agent} {h.source_agent_name}
                      </td>
                      <td>
                        {h.target_agent} {h.target_agent_name}
                      </td>
                      <td>{h.data_type}</td>
                      <td>{h.item_count} items</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
