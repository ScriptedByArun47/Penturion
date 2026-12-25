import { apiRequest } from "./client";
import type { Finding, FindingAnalysis, FindingRetestResult, FindingUpdate } from "../types";

export const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

const mockFindings: Finding[] = [
  {
    id: "fnd-mock-1",
    scan_id: "scan-mock-1",
    scanner_name: "A11",
    title: "Missing Content-Security-Policy header",
    severity: "low",
    status: "new",
    in_report: false,
    description: "CSP header is not configured.",
    evidence: { missing_header: "content-security-policy" },
    remediation: "Configure a Content-Security-Policy header.",
    cvss_score: 3.7,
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

export async function updateFinding(
  findingId: string,
  input: FindingUpdate,
): Promise<Finding> {
  if (USE_MOCK) {
    const idx = mockFindings.findIndex((f) => f.id === findingId);
    if (idx !== -1) {
      mockFindings[idx] = { ...mockFindings[idx], ...input };
      return mockFindings[idx];
    }
    throw new Error("Finding not found.");
  }
  return apiRequest<Finding>(`/findings/${findingId}`, {
    method: "PATCH",
    json: input,
  });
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

export async function retestFinding(
  findingId: string,
): Promise<FindingRetestResult> {
  if (USE_MOCK) {
    const idx = mockFindings.findIndex((f) => f.id === findingId);
    const updated =
      idx !== -1
        ? (mockFindings[idx] = { ...mockFindings[idx], status: "retest" })
        : { ...mockFindings[0], id: findingId, status: "retest" };
    return {
      finding: updated,
      retest_scan_id: "scan-retest-mock",
      message: "Verification scan queued for retest.",
    };
  }
  return apiRequest<FindingRetestResult>(`/findings/${findingId}/retest`, {
    method: "POST",
  });
}
