import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { AgentExecution } from "../../types";

const AGENT_PIPELINE_STAGES: {
  stage: string;
  agents: { id: string; name: string }[];
}[] = [
  {
    stage: "Stage 1 · Recon",
    agents: [{ id: "A01", name: "Subdomain Discovery" }],
  },
  {
    stage: "Stage 2 · DNS",
    agents: [{ id: "A02", name: "DNS Enumeration" }],
  },
  {
    stage: "Stage 3 · Hosts",
    agents: [{ id: "A03", name: "Live Host Discovery" }],
  },
  {
    stage: "Stage 4 · Surface & Checks",
    agents: [
      { id: "A04", name: "Port Scanning" },
      { id: "A05", name: "Web Crawling" },
      { id: "A06", name: "Tech Fingerprint" },
      { id: "A07", name: "Directory Discovery" },
      { id: "A11", name: "Security Headers" },
      { id: "A12", name: "TLS Config" },
      { id: "A16", name: "HTTP Methods" },
    ],
  },
  {
    stage: "Stage 5 · Deep Analysis",
    agents: [
      { id: "A08", name: "Sensitive Files" },
      { id: "A09", name: "JS Discovery" },
      { id: "A13", name: "CVE Detection" },
      { id: "A14", name: "Info Disclosure" },
      { id: "A15", name: "Cookie Security" },
    ],
  },
  {
    stage: "Stage 6 · Secrets",
    agents: [{ id: "A10", name: "Secret Analysis" }],
  },
];

export default function AgentTimelineChart({
  executions = [],
  title = "Agent Execution Timeline",
}: {
  executions?: AgentExecution[];
  title?: string;
}) {
  const execMap = new Map(executions.map((e) => [e.agent_id, e]));

  const chartData = AGENT_PIPELINE_STAGES.flatMap((s, stageIdx) =>
    s.agents.map((a) => {
      const ex = execMap.get(a.id);
      return {
        agent: a.id,
        name: a.name,
        stage: stageIdx + 1,
        durationMs: ex?.duration_ms ?? 0,
        findings: ex?.findings_count ?? 0,
        assets: ex?.assets_discovered ?? 0,
        status: ex?.status ?? "pending",
      };
    }),
  );

  return (
    <div className="card">
      <div className="toolbar" style={{ justifyContent: "space-between", marginBottom: 14 }}>
        <h2 style={{ margin: 0 }}>{title}</h2>
        <span className="pill">
          {executions.length > 0
            ? `${executions.filter((e) => e.status === "completed").length} / ${executions.length} agents completed`
            : "16-Agent Dependency Pipeline (A01–A16)"}
        </span>
      </div>

      {/* Dependency Stage Stepper */}
      <div className="timeline-stages">
        {AGENT_PIPELINE_STAGES.map((group) => (
          <div key={group.stage} className="timeline-stage">
            <div className="timeline-stage-title">{group.stage}</div>
            <div className="timeline-agents">
              {group.agents.map((a) => {
                const ex = execMap.get(a.id);
                const status = ex?.status ?? "pending";
                return (
                  <div
                    key={a.id}
                    className={`agent-chip agent-chip-${status}`}
                    title={`${a.id} ${a.name} — ${status}${ex?.duration_ms ? ` (${ex.duration_ms}ms)` : ""}`}
                  >
                    <span className={`agent-dot agent-dot-${status}`} />
                    <strong>{a.id}</strong>
                    <span className="agent-chip-name">{a.name}</span>
                    {ex && (ex.findings_count > 0 || ex.assets_discovered > 0) && (
                      <span className="agent-chip-metric">
                        {ex.findings_count}F · {ex.assets_discovered}A
                      </span>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        ))}
      </div>

      {/* Timeline Line Graph */}
      <div style={{ marginTop: 18 }}>
        <div className="muted" style={{ marginBottom: 8 }}>
          Execution duration (ms), findings, and discovered assets across A01–A16
        </div>
        <ResponsiveContainer width="100%" height={240}>
          <LineChart data={chartData}>
            <CartesianGrid strokeDasharray="3 3" stroke="#233042" />
            <XAxis dataKey="agent" stroke="#94a3b8" fontSize={12} />
            <YAxis yAxisId="left" stroke="#38bdf8" fontSize={12} />
            <YAxis yAxisId="right" orientation="right" allowDecimals={false} stroke="#f59e0b" fontSize={12} />
            <Tooltip
              contentStyle={{
                background: "#0f1722",
                border: "1px solid #2a3441",
                borderRadius: "8px",
              }}
              labelFormatter={(label) => {
                const row = chartData.find((d) => d.agent === label);
                return row ? `${row.agent} · ${row.name} (${row.status})` : String(label);
              }}
            />
            <Legend />
            <Line
              yAxisId="left"
              type="monotone"
              dataKey="durationMs"
              name="Duration (ms)"
              stroke="#38bdf8"
              strokeWidth={2.5}
              dot={{ r: 3 }}
              activeDot={{ r: 5 }}
            />
            <Line
              yAxisId="right"
              type="monotone"
              dataKey="findings"
              name="Findings"
              stroke="#ef4444"
              strokeWidth={2}
              dot={{ r: 3 }}
            />
            <Line
              yAxisId="right"
              type="monotone"
              dataKey="assets"
              name="Assets Discovered"
              stroke="#22c55e"
              strokeWidth={2}
              dot={{ r: 3 }}
            />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
