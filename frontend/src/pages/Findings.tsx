import { useCallback, useEffect, useState } from "react";
import { listFindings } from "../api/findings";
import type { Finding } from "../types";
import DataTable from "../components/common/DataTable";
import StatusBadge from "../components/common/StatusBadge";

const SEVERITIES = ["all", "critical", "high", "medium", "low", "informational"] as const;

export default function Findings() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const severity = severityFilter === "all" ? undefined : severityFilter;
      setFindings(await listFindings(undefined, severity));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings.");
    } finally {
      setLoading(false);
    }
  }, [severityFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading findings...</div>
      </div>
    );
  }

  return (
    <div className="card">
      <div className="toolbar">
        <h2 style={{ margin: 0, marginRight: "auto" }}>Vulnerability Findings</h2>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          aria-label="Filter by severity"
        >
          {SEVERITIES.map((sev) => (
            <option key={sev} value={sev}>
              Severity: {sev}
            </option>
          ))}
        </select>
      </div>

      {error && <div className="error" role="alert">{error}</div>}

      <DataTable
        rows={findings}
        columns={[
          { header: "ID", render: (f) => f.id.slice(0, 8) },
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
          {
            header: "Detected",
            render: (f) => (f.created_at ? f.created_at.slice(0, 16).replace("T", " ") : "-"),
          },
        ]}
      />
    </div>
  );
}
