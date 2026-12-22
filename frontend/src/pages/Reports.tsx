import { useCallback, useEffect, useState } from "react";
import { downloadReport, listReports } from "../api/reports";
import type { Report } from "../types";
import DataTable from "../components/common/DataTable";
import StatusBadge from "../components/common/StatusBadge";

export default function Reports() {
  const [reports, setReports] = useState<Report[]>([]);
  const [loading, setLoading] = useState(true);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setReports(await listReports());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load reports.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const onDownload = async (scanId: string, format: "json" | "text" | "pdf") => {
    setDownloadingId(scanId);
    setError(null);
    try {
      await downloadReport(scanId, format);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download report.");
    } finally {
      setDownloadingId(null);
    }
  };

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading reports...</div>
      </div>
    );
  }

  return (
    <div className="card">
      <h2>Assessment Reports</h2>
      {error && <div className="error" role="alert">{error}</div>}

      <DataTable
        rows={reports}
        columns={[
          { header: "Scan ID", render: (r) => r.scan_id.slice(0, 8) },
          { header: "Name", render: (r) => r.name },
          { header: "Project", render: (r) => r.project },
          { header: "Status", render: (r) => <StatusBadge label={r.scan_status} /> },
          { header: "Findings", render: (r) => r.findings_count },
          {
            header: "Generated",
            render: (r) => (r.generated ? r.generated.slice(0, 16).replace("T", " ") : "-"),
          },
          {
            header: "Download",
            render: (r) => (
              <span className="toolbar" style={{ margin: 0, gap: "6px" }}>
                <button
                  type="button"
                  disabled={downloadingId === r.scan_id}
                  onClick={() => void onDownload(r.scan_id, "pdf")}
                >
                  PDF
                </button>
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={downloadingId === r.scan_id}
                  onClick={() => void onDownload(r.scan_id, "json")}
                >
                  JSON
                </button>
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={downloadingId === r.scan_id}
                  onClick={() => void onDownload(r.scan_id, "text")}
                >
                  TXT
                </button>
              </span>
            ),
          },
        ]}
      />
    </div>
  );
}
