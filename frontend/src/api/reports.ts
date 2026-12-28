import { API_BASE_URL, ApiError, apiRequest, tokenStore } from "./client";
import type { Report, ReportDownloadOptions } from "../types";

export const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

const mockReports: Report[] = [
  {
    id: "scan-mock-1",
    scan_id: "scan-mock-1",
    name: "Internal Web Apps - demo.example.com",
    project: "Internal Web Apps",
    target: "demo.example.com",
    scan_status: "completed",
    findings_count: 1,
    severity_counts: { critical: 0, high: 0, medium: 0, low: 1, informational: 0 },
    generated: new Date().toISOString(),
  },
];

export async function listReports(): Promise<Report[]> {
  if (USE_MOCK) return [...mockReports];
  return apiRequest<Report[]>("/reports");
}

export async function downloadReport(
  scanId: string,
  format: "json" | "text" | "pdf" = "json",
  options: ReportDownloadOptions = {},
): Promise<void> {
  if (USE_MOCK) {
    const blob = new Blob([JSON.stringify(mockReports, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `penturion-report-${scanId}.json`;
    a.click();
    URL.revokeObjectURL(url);
    return;
  }

  const params = new URLSearchParams({ format });
  if (options.audience) params.set("audience", options.audience);
  if (options.include_summary !== undefined) {
    params.set("include_summary", String(options.include_summary));
  }
  if (options.include_scope !== undefined) {
    params.set("include_scope", String(options.include_scope));
  }
  if (options.include_evidence !== undefined) {
    params.set("include_evidence", String(options.include_evidence));
  }
  if (options.only_in_report !== undefined) {
    params.set("only_in_report", String(options.only_in_report));
  }

  const token = tokenStore.get();
  const response = await fetch(
    `${API_BASE_URL}/reports/${encodeURIComponent(scanId)}/download?${params.toString()}`,
    {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    },
  );

  if (!response.ok) {
    throw new ApiError(response.status, `Failed to download report (${response.status})`);
  }

  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  const ext = format === "text" ? "txt" : format;
  a.download = `penturion-report-${scanId}.${ext}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
