import { apiRequest } from "./client";
import type { Finding } from "../types";

export const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

const mockFindings: Finding[] = [
  {
    id: "fnd-mock-1",
    scan_id: "scan-mock-1",
    scanner_name: "A11",
    title: "Missing Content-Security-Policy header",
    severity: "low",
    description: "CSP header is not configured.",
    evidence: { missing_header: "content-security-policy" },
    remediation: "Configure a Content-Security-Policy header.",
    created_at: new Date().toISOString(),
  },
];

export async function listFindings(
  scanId?: string,
  severity?: string,
): Promise<Finding[]> {
  if (USE_MOCK) return [...mockFindings];
  const params = new URLSearchParams();
  if (scanId) params.set("scan_id", scanId);
  if (severity) params.set("severity", severity);
  const query = params.toString() ? `?${params.toString()}` : "";
  return apiRequest<Finding[]>(`/findings${query}`);
}
