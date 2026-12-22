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

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong.";
}

export default function Authorization() {
  const { user, isReviewer } = useAuth();
  const [searchParams] = useSearchParams();
  const requestedTargetId = searchParams.get("target");

  const [targets, setTargets] = useState<Target[]>([]);
  const [requests, setRequests] = useState<AuthorizationRequest[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [showNewForm, setShowNewForm] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Review form state
  const [checkSigned, setCheckSigned] = useState(false);
  const [checkScope, setCheckScope] = useState(false);
  const [checkWindow, setCheckWindow] = useState(false);
  const [reviewReason, setReviewReason] = useState("");
  const [reviewing, setReviewing] = useState(false);

  // New request form state
  const [targetId, setTargetId] = useState("");
  const [evidence, setEvidence] = useState("");
  const [scope, setScope] = useState("");
  const [submitting, setSubmitting] = useState(false);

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
      const allTargets = targetLists.flat();
      setTargets(allTargets);
      setRequests(requestList);
      setTargetId((prev) => prev || requestedTargetId || allTargets[0]?.id || "");
      setSelectedId((prev) => {
        if (prev && requestList.some((r) => r.id === prev)) return prev;
        if (requestedTargetId) {
          const match = requestList.find((r) => r.target_id === requestedTargetId);
          if (match) return match.id;
        }
        return (
          requestList.find((r) => r.status === "pending")?.id ??
          requestList[0]?.id ??
          null
        );
      });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [requestedTargetId]);

  useEffect(() => {
    void load();
  }, [load]);

  const targetById = useMemo(() => {
    const map = new Map<string, Target>();
    for (const t of targets) {
      map.set(t.id, t);
    }
    return map;
  }, [targets]);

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
      setShowNewForm(false);
      setEvidence("");
      setScope("");
      setNotice("Authorization request submitted. It is awaiting review.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const onReview = async (status: "approved" | "rejected") => {
    if (!selectedRequest) return;
    if (!reviewReason.trim()) {
      setError("Please enter a review reason before submitting.");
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
    if (
      !window.confirm(
        "Revoke this authorization? Any further scans for this target will be denied.",
      )
    ) {
      return;
    }
    setError(null);
    setNotice(null);
    try {
      await revokeAuthorizationRequest(request.id);
      setNotice("Authorization has been revoked.");
      await load();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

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
          <h1 className="page-title">Permission to test</h1>
        </div>
      </div>

      {notice && <div className="notice" role="status">{notice}</div>}
      {error && <div className="error" role="alert">{error}</div>}

      <div className="grid-2-1">
        <div className="card">
          {showNewForm || !selectedRequest ? (
            <>
              <div className="card-title-row">
                <h2>New authorization request</h2>
                {selectedRequest && (
                  <button
                    type="button"
                    className="btn-ghost btn-sm"
                    onClick={() => setShowNewForm(false)}
                  >
                    Back to review
                  </button>
                )}
              </div>
              {targets.length === 0 ? (
                <div className="empty">Add a target first, then request authorization for it.</div>
              ) : (
                <form onSubmit={onCreate} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                  <label className="field">
                    <span>Target</span>
                    <select value={targetId} onChange={(e) => setTargetId(e.target.value)}>
                      {targets.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.value} ({t.target_type})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="field">
                    <span>Scope</span>
                    <input
                      value={scope}
                      onChange={(e) => setScope(e.target.value)}
                      placeholder="example.com/*"
                      maxLength={10000}
                      required
                    />
                  </label>
                  <label className="field">
                    <span>Evidence reference</span>
                    <input
                      value={evidence}
                      onChange={(e) => setEvidence(e.target.value)}
                      placeholder="signed-scope.pdf"
                      maxLength={500}
                      required
                    />
                  </label>
                  <div className="toolbar">
                    <button type="submit" disabled={submitting}>
                      {submitting ? "Submitting..." : "Submit request"}
                    </button>
                  </div>
                </form>
              )}
            </>
          ) : (
            <>
              <div className="card-title-row">
                <h2>
                  Request: {targetById.get(selectedRequest.target_id)?.value ?? selectedRequest.target_id}
                </h2>
                <StatusBadge
                  label={
                    selectedRequest.status === "pending"
                      ? "Awaiting review"
                      : selectedRequest.status
                  }
                />
              </div>

              <div className="kv-row">
                <span className="kv-label">Requested by</span>
                <span className="kv-value">{selectedRequest.requested_by}</span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Scope</span>
                <span className="kv-value mono">{selectedRequest.requested_scope}</span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Evidence</span>
                <span className="kv-value" style={{ color: "var(--accent)" }}>
                  {selectedRequest.evidence_reference}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Testing window</span>
                <span className="kv-value">
                  {selectedRequest.expires_at
                    ? `Expires ${selectedRequest.expires_at.slice(0, 10)}`
                    : "Not provided"}
                </span>
              </div>

              {selectedRequest.review_reason && (
                <div className="kv-row">
                  <span className="kv-label">Review reason</span>
                  <span className="kv-value">{selectedRequest.review_reason}</span>
                </div>
              )}

              {isReviewer && selectedRequest.status === "pending" && (
                <>
                  <div className="check-list">
                    <label className="check-item">
                      <input
                        type="checkbox"
                        checked={checkSigned}
                        onChange={(e) => setCheckSigned(e.target.checked)}
                      />
                      <span>The asset owner signed the document</span>
                    </label>
                    <label className="check-item">
                      <input
                        type="checkbox"
                        checked={checkScope}
                        onChange={(e) => setCheckScope(e.target.checked)}
                      />
                      <span>The scope matches the document</span>
                    </label>
                    <label className="check-item">
                      <input
                        type="checkbox"
                        checked={checkWindow}
                        onChange={(e) => setCheckWindow(e.target.checked)}
                      />
                      <span>A testing window and contact are recorded</span>
                    </label>
                  </div>

                  <label className="field" style={{ marginBottom: 16 }}>
                    <span>Review reason</span>
                    <input
                      value={reviewReason}
                      onChange={(e) => setReviewReason(e.target.value)}
                      placeholder="Required"
                    />
                  </label>

                  <div className="toolbar">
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
                      className="btn-ghost"
                      disabled={reviewing}
                      onClick={() => void onReview("rejected")}
                    >
                      Reject
                    </button>
                  </div>
                </>
              )}

              {isReviewer && selectedRequest.status === "approved" && (
                <div className="toolbar" style={{ marginTop: 18 }}>
                  <button
                    type="button"
                    className="btn-danger"
                    onClick={() => void onRevoke(selectedRequest)}
                  >
                    Revoke authorization
                  </button>
                </div>
              )}
            </>
          )}
        </div>

        <div className="card">
          <h2>History</h2>
          {requests.length === 0 ? (
            <div className="empty" style={{ padding: "12px 0" }}>
              No requests yet.
            </div>
          ) : (
            <div className="list-rows" style={{ marginBottom: 16 }}>
              {requests.map((r) => {
                const targetVal = targetById.get(r.target_id)?.value ?? r.target_id;
                const isSelected = r.id === selectedId && !showNewForm;
                return (
                  <div
                    key={r.id}
                    onClick={() => {
                      setSelectedId(r.id);
                      setShowNewForm(false);
                    }}
                    style={{
                      padding: "10px 8px",
                      borderRadius: 10,
                      cursor: "pointer",
                      background: isSelected ? "var(--panel-subtle)" : "transparent",
                      borderBottom: "1px solid var(--line-soft)",
                    }}
                  >
                    <div className="card-title-row" style={{ marginBottom: 4 }}>
                      <span style={{ fontWeight: 600, fontSize: "0.9rem" }}>{targetVal}</span>
                      <StatusBadge label={r.status} />
                    </div>
                    <div className="muted" style={{ fontSize: "0.8rem" }}>
                      {r.review_reason
                        ? `${r.review_reason}${r.expires_at ? ` Expires ${r.expires_at.slice(0, 10)}.` : ""}`
                        : r.expires_at
                          ? `Expires ${r.expires_at.slice(0, 10)}.`
                          : `Requested ${r.created_at.slice(0, 10)}`}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          <button
            type="button"
            className="btn-ghost btn-block"
            onClick={() => setShowNewForm(true)}
          >
            New request
          </button>
        </div>
      </div>
    </>
  );
}
