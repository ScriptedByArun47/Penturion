import { API_BASE_URL, apiRequest, tokenStore } from "./client";
import type {
  AdminAgentRunDetail,
  AdminAgentRunSummary,
  AdminAuditLogItem,
  AdminDashboard,
  AdminHandoffItem,
  AdminScanSummary,
  AdminUserItem,
  PaginatedResponse,
} from "../types";

export function getAdminDashboard(): Promise<AdminDashboard> {
  return apiRequest<AdminDashboard>("/admin/dashboard");
}

export function listAdminScans(
  page = 1,
  pageSize = 20,
): Promise<PaginatedResponse<AdminScanSummary>> {
  return apiRequest<PaginatedResponse<AdminScanSummary>>(
    `/admin/scans?page=${page}&page_size=${pageSize}`,
  );
}

export function listScanAgentRuns(
  scanId: string,
  page = 1,
  pageSize = 50,
): Promise<PaginatedResponse<AdminAgentRunSummary>> {
  return apiRequest<PaginatedResponse<AdminAgentRunSummary>>(
    `/admin/scans/${encodeURIComponent(scanId)}/runs?page=${page}&page_size=${pageSize}`,
  );
}

export function getScanAgentRunDetail(
  scanId: string,
  agentId: string,
): Promise<AdminAgentRunDetail> {
  return apiRequest<AdminAgentRunDetail>(
    `/admin/scans/${encodeURIComponent(scanId)}/runs/${encodeURIComponent(agentId)}`,
  );
}

export function listScanHandoffs(
  scanId: string,
  page = 1,
  pageSize = 100,
): Promise<PaginatedResponse<AdminHandoffItem>> {
  return apiRequest<PaginatedResponse<AdminHandoffItem>>(
    `/admin/scans/${encodeURIComponent(scanId)}/handoffs?page=${page}&page_size=${pageSize}`,
  );
}

export async function exportScanTelemetryJson(scanId: string): Promise<string> {
  const token = tokenStore.get();
  const res = await fetch(
    `${API_BASE_URL}/admin/scans/${encodeURIComponent(scanId)}/export`,
    {
      headers: {
        Accept: "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    },
  );
  if (!res.ok) {
    throw new Error(`Export failed (${res.status})`);
  }
  return res.text();
}

export interface TelemetryStreamEvent {
  scan_id: string;
  status: string;
  runs: Array<{
    agent_id: string;
    status: string;
    duration_ms?: number | null;
    findings_count: number;
  }>;
  handoffs_count: number;
}

export function subscribeAdminScanStream(
  scanId: string,
  onEvent: (data: TelemetryStreamEvent) => void,
  onError?: (err: unknown) => void,
): () => void {
  const controller = new AbortController();
  const token = tokenStore.get();

  (async () => {
    try {
      const res = await fetch(
        `${API_BASE_URL}/admin/scans/${encodeURIComponent(scanId)}/stream`,
        {
          signal: controller.signal,
          headers: {
            Accept: "text/event-stream",
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
        },
      );
      if (!res.ok || !res.body) {
        throw new Error(`Stream error (${res.status})`);
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const parts = buf.split("\n\n");
        buf = parts.pop() ?? "";
        for (const chunk of parts) {
          const dataLine = chunk
            .split("\n")
            .find((l) => l.startsWith("data:"));
          if (dataLine) {
            const payload = JSON.parse(dataLine.slice(5).trim()) as TelemetryStreamEvent;
            onEvent(payload);
          }
        }
      }
    } catch (err) {
      if (!(err instanceof DOMException && err.name === "AbortError")) {
        onError?.(err);
      }
    }
  })();

  return () => controller.abort();
}

export function listAdminUsers(
  page = 1,
  pageSize = 50,
): Promise<PaginatedResponse<AdminUserItem>> {
  return apiRequest<PaginatedResponse<AdminUserItem>>(
    `/admin/users?page=${page}&page_size=${pageSize}`,
  );
}

export function inviteAdminUser(data: {
  email: string;
  role: "tester" | "reviewer" | "admin";
  password: string;
}): Promise<AdminUserItem> {
  return apiRequest<AdminUserItem>("/admin/users/invite", {
    method: "POST",
    json: data,
  });
}

export function updateAdminUserRole(
  userId: string,
  role: "tester" | "reviewer" | "admin",
): Promise<AdminUserItem> {
  return apiRequest<AdminUserItem>(`/admin/users/${encodeURIComponent(userId)}/role`, {
    method: "PATCH",
    json: { role },
  });
}

export function updateAdminUserStatus(
  userId: string,
  isActive: boolean,
): Promise<AdminUserItem> {
  return apiRequest<AdminUserItem>(`/admin/users/${encodeURIComponent(userId)}/status`, {
    method: "PATCH",
    json: { is_active: isActive },
  });
}

export function listAdminAuditLogs(params: {
  action?: string;
  q?: string;
  page?: number;
  pageSize?: number;
}): Promise<PaginatedResponse<AdminAuditLogItem>> {
  const qs = new URLSearchParams();
  if (params.action && params.action !== "all") qs.set("action", params.action);
  if (params.q && params.q.trim()) qs.set("q", params.q.trim());
  qs.set("page", String(params.page ?? 1));
  qs.set("page_size", String(params.pageSize ?? 50));
  return apiRequest<PaginatedResponse<AdminAuditLogItem>>(`/admin/audit-logs?${qs.toString()}`);
}
