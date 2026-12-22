import { apiRequest } from "./client";
import type { Finding, FindingAnalysis } from "../types";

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

export async function getFindingEvidence(
  findingId: string,
): Promise<Record<string, unknown>> {
  if (USE_MOCK) {
    return { finding_id: findingId, evidence: mockFindings[0]?.evidence ?? {} };
  }
  return apiRequest<Record<string, unknown>>(`/findings/${findingId}/evidence`);
}

export async function analyzeFinding(
  findingId: string,
): Promise<FindingAnalysis> {
  if (USE_MOCK) {
    return {
      finding_id: findingId,
      title: mockFindings[0]?.title ?? "Sample Finding",
      severity: "low",
      cvss_score: 3.7,
      priority: "P4 - Low",
      risk_summary: "Sample defensive risk summary.",
      remediation_steps: ["Configure a Content-Security-Policy header."],
      verification_guidance: "Re-run an authorized scan to verify.",
    };
  }
  return apiRequest<FindingAnalysis>(`/findings/${findingId}/analyze`, {
    method: "POST",
  });
}
