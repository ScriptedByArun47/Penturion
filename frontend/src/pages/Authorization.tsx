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
  const [evidence, setEvidence] = useState("");
  const [scope, setScope] = useState("");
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
    setSubmitting(true);
    setError(null);
    setNotice(null);
    try {
      const created = await createAuthorizationRequest({
        target_id: targetId,
        evidence_reference: evidence.trim(),
        requested_scope: scope.trim(),
        requested_by: user.email,
      });
      setRequests((prev) => [created, ...prev]);
      setSelectedId(created.id);
      setEvidence("");
      setScope("");
      setNotice("Authorization request submitted.");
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
        </div>
        <div className="page-actions">
          <ThemeToggle />
        </div>
      </div>

      <div className="grid3">
        <div className="kpi-card">
          <span className="kpi-label">Approved</span>
          <span className="kpi-value kpi-value-approved">{approvedCount}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Pending</span>
          <span className="kpi-value kpi-value-medium">{pendingCount}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Days until next expiry</span>
          <span className="kpi-value">{nextExpiry ?? "—"}</span>
        </div>
      </div>

      {notice && <div className="notice" role="status">{notice}</div>}
      {error && <div className="error" role="alert">{error}</div>}

      <div className="grid-2-1">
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

          {user?.role !== "reviewer" && (
            <>
              <h2 style={{ marginTop: 8 }}>New request</h2>
              {targets.length === 0 ? (
                <div className="empty">Add a target first to request authorization.</div>
              ) : (
                <form onSubmit={onCreate} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                  <div className="grid3">
                    <select value={targetId} onChange={(e) => setTargetId(e.target.value)} aria-label="Target">
                      {targets.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.value}
                        </option>
                      ))}
                    </select>
                    <input
                      value={evidence}
                      onChange={(e) => setEvidence(e.target.value)}
                      placeholder="Evidence file or ID (e.g. signed-scope.pdf)"
                      maxLength={500}
                      required
                    />
                    <input
                      value={scope}
                      onChange={(e) => setScope(e.target.value)}
                      placeholder="Scope (e.g. example.com/*)"
                      maxLength={10000}
                      required
                    />
                  </div>
                  <div className="toolbar">
                    <input
                      type="file"
                      aria-label="Attach evidence file name"
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        if (file) setEvidence(file.name);
                      }}
                      style={{ fontSize: "0.78rem", padding: "5px 8px" }}
                    />
                    <button type="submit" disabled={submitting}>
                      {submitting ? "Submitting..." : "Request authorization"}
                    </button>
                  </div>
                </form>
              )}
            </>
          )}
        </div>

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
      </div>
    </>
  );
}
