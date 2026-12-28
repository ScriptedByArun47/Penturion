import { apiRequest } from "./client";
import type {
  AgentExecution,
  Scan,
  ScanCompareResponse,
  ScanCoverageResponse,
  ScanCreate,
} from "../types";

export const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

let mockScans: Scan[] = [
  {
    id: "scan-mock-1",
    target_id: "tgt-001",
    requested_by: "usr-001",
    status: "completed",
    scan_type: "full",
    error_message: null,
    created_at: new Date(Date.now() - 3600000).toISOString(),
    started_at: new Date(Date.now() - 3500000).toISOString(),
    completed_at: new Date(Date.now() - 3000000).toISOString(),
  },
  {
    id: "scan-mock-2",
    target_id: "tgt-002",
    requested_by: "usr-001",
    status: "queued",
    scan_type: "web",
    error_message: null,
    created_at: new Date().toISOString(),
    started_at: null,
    completed_at: null,
  },
];

export async function listScans(): Promise<Scan[]> {
  if (USE_MOCK) return [...mockScans];
  return apiRequest<Scan[]>("/scans");
}

export async function createScan(input: ScanCreate): Promise<Scan> {
  if (USE_MOCK) {
    const newScan: Scan = {
      id: `scan-mock-${Date.now()}`,
      target_id: input.target_id,
      requested_by: "usr-current",
      status: "queued",
      scan_type: input.scan_type ?? "web",
      error_message: null,
      created_at: new Date().toISOString(),
      started_at: null,
      completed_at: null,
    };
    mockScans = [newScan, ...mockScans];
    return newScan;
  }
  return apiRequest<Scan>("/scans", {
    method: "POST",
    json: input,
  });
}

export async function getScan(id: string): Promise<Scan> {
  if (USE_MOCK) {
    const found = mockScans.find((s) => s.id === id);
    if (!found) throw new Error("Scan not found.");
    return found;
  }
  return apiRequest<Scan>(`/scans/${id}`);
}

export async function cancelScan(id: string): Promise<Scan> {
  if (USE_MOCK) {
    mockScans = mockScans.map((s) => (s.id === id ? { ...s, status: "cancelled" } : s));
    const found = mockScans.find((s) => s.id === id);
    if (!found) throw new Error("Scan not found.");
    return found;
  }
  return apiRequest<Scan>(`/scans/${id}/cancel`, { method: "POST" });
}

export async function listScanExecutions(id: string): Promise<AgentExecution[]> {
  if (USE_MOCK) return [];
  return apiRequest<AgentExecution[]>(`/scans/${id}/executions`);
}

export async function compareScans(
  scanId: string,
  baselineScanId: string,
): Promise<ScanCompareResponse> {
  if (USE_MOCK) {
    return {
      baseline_scan_id: baselineScanId,
      current_scan_id: scanId,
      new_count: 1,
      fixed_count: 0,
      still_open_count: 1,
      severity_before: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
      severity_now: { critical: 1, high: 1, medium: 0, low: 0, informational: 0 },
      items: [
        {
          change: "new",
          title: "Missing Content-Security-Policy header",
          severity: "low",
          scanner_name: "A11",
          in_baseline: false,
          in_current: true,
        },
      ],
    };
  }
  return apiRequest<ScanCompareResponse>(
    `/scans/${encodeURIComponent(scanId)}/compare?baseline_scan_id=${encodeURIComponent(baselineScanId)}`,
  );
}

export async function getScanCoverage(scanId: string): Promise<ScanCoverageResponse> {
  if (USE_MOCK) {
    return {
      scan_id: scanId,
      target: "demo.example.com",
      hosts: ["demo.example.com"],
      agents: ["A01", "A02", "A03", "A11"],
      completed_pct: 100,
      failed_count: 0,
      skipped_count: 0,
      cells: [
        {
          agent_id: "A11",
          agent_name: "Security Headers Analysis",
          host: "demo.example.com",
          status: "findings",
          findings_count: 1,
        },
      ],
      not_covered: ["Login and session handling (unauthenticated scan)"],
    };
  }
  return apiRequest<ScanCoverageResponse>(`/scans/${encodeURIComponent(scanId)}/coverage`);
}
