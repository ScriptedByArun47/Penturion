import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { listProjects } from "../api/projects";
import { listTargets } from "../api/targets";
import {
  createAuthorizationRequest,
  listAuthorizationRequests,
  reviewAuthorizationRequest,
  revokeAuthorizationRequest,
} from "../api/authorization";
import type { AuthorizationRequest, Target } from "../types";
import StatusBadge from "../components/common/StatusBadge";
import ThemeToggle from "../components/common/ThemeToggle";

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong.";
}

function daysUntil(iso?: string | null): number | null {
  if (!iso) return null;
  const diff = new Date(iso).getTime() - Date.now();
  return Math.max(0, Math.ceil(diff / (1000 * 60 * 60 * 24)));
}

function extractUrlsFromInScope(inScope: unknown[]): string[] {
  const urls: string[] = [];
  for (const item of inScope) {
    if (!item || typeof item !== "object") continue;
    const record = item as Record<string, unknown>;
    if (typeof record.base_url === "string" && record.base_url.trim()) {
      urls.push(record.base_url.trim());
    } else if (typeof record.url === "string" && record.url.trim()) {
      urls.push(record.url.trim());
    }
  }
  return Array.from(new Set(urls));
}

function extractHostsFromInScope(inScope: unknown[]): string[] {
  const hosts: string[] = [];
  for (const item of inScope) {
    if (!item || typeof item !== "object") continue;
    const record = item as Record<string, unknown>;
    if (typeof record.host === "string" && record.host.trim()) {
      hosts.push(record.host.trim());
    } else if (typeof record.target === "string" && record.target.trim()) {
      hosts.push(record.target.trim());
    }
  }
  return Array.from(new Set(hosts));
}

function buildRequestedScope(rawInput: string, target?: Target): string {
  const fallback = target?.value ? [target.value] : [];
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return JSON.stringify(fallback);
  }

  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (Array.isArray(parsed)) {
      const entries = Array.from(
        new Set(
          parsed
            .filter((entry): entry is string => typeof entry === "string")
            .map((entry) => entry.trim())
            .filter(Boolean),
        ),
      );
      if (entries.length > 0) {
        return JSON.stringify(entries);
      }
    } else if (parsed && typeof parsed === "object") {
      const record = parsed as Record<string, unknown>;
      if (Array.isArray(record.in_scope)) {
        if (target?.target_type === "url") {
          const urls = extractUrlsFromInScope(record.in_scope);
          const matching = urls.filter((u) => {
            try {
              const candidate = new URL(u);
              const registered = new URL(target.value);
              return (
                candidate.protocol === registered.protocol &&
                candidate.hostname.toLowerCase() === registered.hostname.toLowerCase() &&
                candidate.port === registered.port &&
                (candidate.pathname || "/") === (registered.pathname || "/")
              );
            } catch {
              return false;
            }
          });
          if (matching.length > 0) {
            return JSON.stringify(matching);
          }
        } else {
          const hosts = extractHostsFromInScope(record.in_scope);
          if (hosts.length > 0) {
            return JSON.stringify(hosts);
          }
        }
      }
    }
  } catch {
    // Plain-text notes are not a JSON scope array; fall back to the selected target.
  }

  return JSON.stringify(fallback);
}

export default function Authorization() {
  const { user, isReviewer } = useAuth();
  const [searchParams] = useSearchParams();
  const requestedTargetId = searchParams.get("target");
  const requestedRequestId = searchParams.get("request");
  const [filterMode, setFilterMode] = useState<"all" | "pending">("all");

  const [targets, setTargets] = useState<Target[]>([]);
  const [requests, setRequests] = useState<AuthorizationRequest[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // New request form
  const [targetId, setTargetId] = useState("");
  const [testingStarts, setTestingStarts] = useState("");
  const [testingEnds, setTestingEnds] = useState("");
  const [ownerContact, setOwnerContact] = useState("");
  const [evidence, setEvidence] = useState("");
  const [scope, setScope] = useState("");
  const [confirmPermission, setConfirmPermission] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  // Review checklist
  const [checkSigned, setCheckSigned] = useState(false);
  const [checkScope, setCheckScope] = useState(false);
  const [checkWindow, setCheckWindow] = useState(false);
  const [reviewReason, setReviewReason] = useState("");
  const [reviewing, setReviewing] = useState(false);

  const applyLoaded = useCallback(
    (allTargets: Target[], requestList: AuthorizationRequest[]) => {
      setTargets(allTargets);
      setRequests(requestList);
      setTargetId((prev) => prev || requestedTargetId || allTargets[0]?.id || "");
      setSelectedId((prev) => {
        if (requestedRequestId && requestList.some((r) => r.id === requestedRequestId)) {
          return requestedRequestId;
        }
        if (prev && requestList.some((r) => r.id === prev)) return prev;
        if (requestedTargetId) {
          const match = requestList.find((r) => r.target_id === requestedTargetId);
          if (match) return match.id;
        }
        return requestList.find((r) => r.status === "pending")?.id ?? requestList[0]?.id ?? null;
      });
    },
    [requestedTargetId, requestedRequestId],
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [projectList, requestList] = await Promise.all([
        listProjects(),
        listAuthorizationRequests(),
      ]);
      const targetLists = await Promise.all(
        projectList.map((p) => listTargets(p.id).catch(() => [] as Target[])),
      );
      applyLoaded(targetLists.flat(), requestList);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [applyLoaded]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [projectList, requestList] = await Promise.all([
          listProjects(),
          listAuthorizationRequests(),
        ]);
        const targetLists = await Promise.all(
          projectList.map((p) => listTargets(p.id).catch(() => [] as Target[])),
        );
        if (!cancelled) applyLoaded(targetLists.flat(), requestList);
      } catch (err) {
        if (!cancelled) setError(errorMessage(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [applyLoaded]);

  const targetById = useMemo(
    () => new Map(targets.map((t) => [t.id, t])),
    [targets],
  );

  const selectedRequest = useMemo(
    () => requests.find((r) => r.id === selectedId) ?? null,
    [requests, selectedId],
  );

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!user || !targetId) return;
    if (!confirmPermission && user.role !== "reviewer") {
      setError("Please confirm the owner gave written permission for this scope and dates.");
      return;
    }
    setSubmitting(true);
    setError(null);
    setNotice(null);
    try {
      const selectedTarget = targetById.get(targetId);
      const created = await createAuthorizationRequest({
        target_id: targetId,
        evidence_reference: evidence.trim(),
        requested_scope: buildRequestedScope(scope, selectedTarget),
        requested_by: user.email,
      });
      setRequests((prev) => [created, ...prev]);
      setSelectedId(created.id);
      setEvidence("");
      setScope("");
      setOwnerContact("");
      setTestingStarts("");
      setTestingEnds("");
      setConfirmPermission(false);
      setNotice("Authorization request sent to reviewer.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const onReview = async (status: "approved" | "rejected") => {
    if (!selectedRequest) return;
    if (!reviewReason.trim()) {
      setError("Review reason is required.");
      return;
    }
    setReviewing(true);
    setError(null);
    setNotice(null);
    try {
      await reviewAuthorizationRequest(selectedRequest.id, {
        status,
        review_reason: reviewReason.trim(),
        validity_days: 90,
      });
      setReviewReason("");
      setCheckSigned(false);
      setCheckScope(false);
      setCheckWindow(false);
      setNotice(`Request ${status}.`);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setReviewing(false);
    }
  };

  const onRevoke = async (request: AuthorizationRequest) => {
    if (!window.confirm("Revoke this authorization?")) return;
    setError(null);
    setNotice(null);
    try {
      await revokeAuthorizationRequest(request.id);
      setNotice("Authorization revoked.");
      await load();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const approvedCount = requests.filter((r) => r.status === "approved").length;
  const pendingCount = requests.filter((r) => r.status === "pending").length;
  const rejectedCount = requests.filter(
    (r) => r.status === "rejected" || r.status === "revoked",
  ).length;
  const nextExpiry = requests
    .filter((r) => r.status === "approved")
    .map((r) => daysUntil(r.expires_at))
    .filter((d): d is number => d !== null)
    .sort((a, b) => a - b)[0];

  if (loading) {
    return (
      <div className="card">
        <div className="empty">Loading authorization requests...</div>
      </div>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Authorization</h1>
          <p className="page-subtitle">Upload written permission. A reviewer approves it before scanning is allowed</p>
        </div>
        <div className="page-actions">
          <ThemeToggle />
        </div>
      </div>

      <div className="grid3" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
        <div className="kpi-card kpi-card-approved">
          <span className="kpi-value kpi-value-approved">{approvedCount}</span>
          <span className="kpi-label">Approved</span>
        </div>
        <div className="kpi-card kpi-card-medium">
          <span className="kpi-value kpi-value-medium">{pendingCount}</span>
          <span className="kpi-label">Waiting for reviewer</span>
        </div>
        <div className="kpi-card kpi-card-critical">
          <span className="kpi-value kpi-value-critical">{rejectedCount}</span>
          <span className="kpi-label">Rejected</span>
        </div>
        <div className="kpi-card kpi-card-info">
          <span className="kpi-value">{nextExpiry ?? "—"}</span>
          <span className="kpi-label">Days to next expiry</span>
        </div>
      </div>

      {notice && <div className="notice" role="status">{notice}</div>}
      {error && <div className="error" role="alert">{error}</div>}

      {user?.role !== "reviewer" && (
        <div className="grid-2-1">
          <div className="card">
            <div className="card-title-row">
              <h2>New authorization request</h2>
              <span className="muted" style={{ fontSize: "0.78rem" }}>* required</span>
            </div>
            {targets.length === 0 ? (
              <div className="empty">Add a target first to request authorization.</div>
            ) : (
              <form onSubmit={onCreate} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                <div className="grid3">
                  <label className="field">
                    <span>Target *</span>
                    <select value={targetId} onChange={(e) => setTargetId(e.target.value)} aria-label="Target">
                      {targets.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.value}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="field">
                    <span>Testing starts *</span>
                    <input
                      type="date"
                      value={testingStarts}
                      onChange={(e) => setTestingStarts(e.target.value)}
                    />
                  </label>
                  <label className="field">
                    <span>Testing ends *</span>
                    <input
                      type="date"
                      value={testingEnds}
                      onChange={(e) => setTestingEnds(e.target.value)}
                    />
                  </label>
                </div>

                <label className="field" style={{ maxWidth: 320 }}>
                  <span>Owner contact *</span>
                  <input
                    type="email"
                    value={ownerContact}
                    onChange={(e) => setOwnerContact(e.target.value)}
                    placeholder="owner@example.com"
                  />
                </label>

                <div className="field">
                  <span>Permission evidence *</span>
                  <div
                    style={{
                      border: "1px dashed var(--line)",
                      borderRadius: 8,
                      padding: "22px 16px",
                      textAlign: "center",
                      background: "var(--panel-subtle)",
                      display: "flex",
                      flexDirection: "column",
                      alignItems: "center",
                      gap: 10,
                    }}
                  >
                    <strong style={{ color: "var(--text)", fontSize: "0.86rem" }}>
                      {evidence ? `Selected: ${evidence}` : "Drag and drop permission files here"}
                    </strong>
                    <div className="toolbar" style={{ justifyContent: "center", gap: 8 }}>
                      <label className="btn btn-ghost btn-sm" style={{ cursor: "pointer" }}>
                        Browse files
                        <input
                          type="file"
                          aria-label="Attach evidence file name"
                          onChange={(e) => {
                            const file = e.target.files?.[0];
                            if (!file) return;
                            setEvidence(file.name);
                            if (
                              !scope.trim() &&
                              (file.name.toLowerCase().endsWith(".json") ||
                                file.type === "application/json")
                            ) {
                              void file.text().then((text) => {
                                setScope(text);
                              });
                            }
                          }}
                          style={{ display: "none" }}
                        />
                      </label>
                      <input
                        value={evidence}
                        onChange={(e) => setEvidence(e.target.value)}
                        placeholder="or enter evidence ID (e.g. signed-scope.pdf)"
                        maxLength={500}
                        required
                        style={{ minWidth: 240 }}
                      />
                    </div>
                    <span className="muted" style={{ fontSize: "0.75rem" }}>
                      PDF, PNG or JPG &middot; up to 10 MB each &middot; 5 files at most
                    </span>
                  </div>
                </div>

                <label className="field">
                  <span>Notes for the reviewer</span>
                  <textarea
                    rows={3}
                    value={scope}
                    onChange={(e) => setScope(e.target.value)}
                    placeholder="Rate limits, excluded hours, test accounts"
                    maxLength={10000}
                  />
                </label>

                <label className="check-item">
                  <input
                    type="checkbox"
                    checked={confirmPermission}
                    onChange={(e) => setConfirmPermission(e.target.checked)}
                  />
                  <span>I confirm the owner gave written permission for this scope and these dates. *</span>
                </label>

                <div style={{ display: "flex", justifyContent: "flex-end" }}>
                  <button type="submit" disabled={submitting}>
                    {submitting ? "Sending..." : "Send to reviewer"}
                  </button>
                </div>
              </form>
            )}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <div className="card">
              <h2>How approval works</h2>
              <div style={{ display: "flex", flexDirection: "column", gap: 12, fontSize: "0.84rem" }}>
                <div>
                  <strong>1. Upload</strong>
                  <div className="muted">Add the signed permission and testing window.</div>
                </div>
                <div>
                  <strong>2. Review</strong>
                  <div className="muted">A different person checks it in the reviewer account.</div>
                </div>
                <div>
                  <strong>3. Scan</strong>
                  <div className="muted">Scanning opens only between the approved dates.</div>
                </div>
              </div>
            </div>

            <div className="card">
              <h2>A valid document shows</h2>
              <div style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: "0.82rem" }}>
                {[
                  "Owner name and signature",
                  "Domains and IP addresses in scope",
                  "Start and end dates",
                  "Emergency contact",
                ].map((item) => (
                  <div
                    key={item}
                    style={{
                      padding: "8px 10px",
                      borderRadius: 6,
                      border: "1px solid var(--line-soft)",
                      background: "var(--panel-subtle)",
                    }}
                  >
                    {item}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      <div className={isReviewer ? "grid-2-1" : undefined}>
        <div className="card">
          <div className="card-title-row">
            <h2>Requests</h2>
            {isReviewer && (
              <div className="toolbar" style={{ gap: 6 }}>
                <button
                  type="button"
                  className={filterMode === "all" ? "btn-primary btn-sm" : "btn-ghost btn-sm"}
                  onClick={() => setFilterMode("all")}
                >
                  All ({requests.length})
                </button>
                <button
                  type="button"
                  className={filterMode === "pending" ? "btn-primary btn-sm" : "btn-ghost btn-sm"}
                  onClick={() => setFilterMode("pending")}
                >
                  Pending review ({pendingCount})
                </button>
              </div>
            )}
          </div>
          {requests.length === 0 ? (
            <div className="empty">No authorization requests yet.</div>
          ) : (
            <div className="table-wrap" style={{ marginBottom: 20 }}>
              <table className="table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Requester</th>
                    <th>Status</th>
                    <th>Evidence</th>
                    <th>Requested</th>
                    <th>Expires</th>
                  </tr>
                </thead>
                <tbody>
                  {(filterMode === "pending"
                    ? requests.filter((r) => r.status === "pending")
                    : requests
                  ).map((r) => {
                    const targetVal =
                      r.target_value ?? targetById.get(r.target_id)?.value ?? r.target_id;
                    return (
                      <tr
                        key={r.id}
                        className={r.id === selectedId ? "row-selected" : undefined}
                        onClick={() => setSelectedId(r.id)}
                        style={{ cursor: "pointer" }}
                      >
                        <td><strong>{targetVal}</strong></td>
                        <td className="muted">{r.requested_by}</td>
                        <td><StatusBadge label={r.status} /></td>
                        <td className="muted">{r.evidence_reference}</td>
                        <td className="muted mono">{r.created_at.slice(0, 10)}</td>
                        <td className="muted mono">
                          {r.expires_at ? r.expires_at.slice(0, 10) : "Not set"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {!isReviewer ? null : null}
        </div>

        {isReviewer && (
        <div className="card">
          <h2>
            Review:{" "}
            {selectedRequest
              ? selectedRequest.target_value ??
                targetById.get(selectedRequest.target_id)?.value ??
                selectedRequest.target_id
              : "—"}
          </h2>

          {!selectedRequest ? (
            <div className="empty">Select a request to review.</div>
          ) : (
            <>
              <div className="muted" style={{ marginBottom: 10 }}>
                Status: <StatusBadge label={selectedRequest.status} /> &middot; Requester:{" "}
                <span className="mono">{selectedRequest.requested_by}</span> &middot; Scope:{" "}
                <span className="mono">{selectedRequest.requested_scope}</span>
              </div>

              {isReviewer && selectedRequest.status === "pending" && (
                <>
                  <div className="check-list">
                    <label className="check-item">
                      <input
                        type="checkbox"
                        checked={checkSigned}
                        onChange={(e) => setCheckSigned(e.target.checked)}
                      />
                      <span>Signed permission from the owner</span>
                    </label>
                    <label className="check-item">
                      <input
                        type="checkbox"
                        checked={checkScope}
                        onChange={(e) => setCheckScope(e.target.checked)}
                      />
                      <span>Scope matches the document</span>
                    </label>
                    <label className="check-item">
                      <input
                        type="checkbox"
                        checked={checkWindow}
                        onChange={(e) => setCheckWindow(e.target.checked)}
                      />
                      <span>Testing window and contact recorded</span>
                    </label>
                  </div>

                  <input
                    value={reviewReason}
                    onChange={(e) => setReviewReason(e.target.value)}
                    placeholder="Review reason (required)"
                    style={{ width: "100%", marginBottom: 12 }}
                  />

                  <div className="toolbar" style={{ marginBottom: 12 }}>
                    <button
                      type="button"
                      className="btn-primary"
                      disabled={reviewing}
                      onClick={() => void onReview("approved")}
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      className="btn-danger"
                      disabled={reviewing}
                      onClick={() => void onReview("rejected")}
                    >
                      Reject
                    </button>
                  </div>
                  <p className="muted" style={{ margin: 0, fontSize: "0.78rem" }}>
                    The reviewer must be a different person from the requester.
                  </p>
                </>
              )}

              {isReviewer && selectedRequest.status === "approved" && (
                <div style={{ marginTop: 12 }}>
                  <p className="muted" style={{ margin: "0 0 12px" }}>
                    Approved reason: {selectedRequest.review_reason ?? "—"}
                  </p>
                  <button
                    type="button"
                    className="btn-danger"
                    onClick={() => void onRevoke(selectedRequest)}
                  >
                    Revoke authorization
                  </button>
                </div>
              )}

              {(!isReviewer ||
                (selectedRequest.status !== "pending" && selectedRequest.status !== "approved")) && (
                <p className="muted" style={{ margin: "12px 0 0" }}>
                  {selectedRequest.review_reason
                    ? `Review note: ${selectedRequest.review_reason}`
                    : "Awaiting reviewer decision."}
                </p>
              )}
            </>
          )}
        </div>
        )}
      </div>
    </>
  );
}
