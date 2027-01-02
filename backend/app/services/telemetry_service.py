"""Telemetry capture, handoff recording, audit logging, and retention cleanup."""

from __future__ import annotations

import contextvars
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Sequence

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.config import settings
from app.core.redaction import (
    compress_and_limit,
    redact_headers,
    redact_json,
    redact_text,
    redact_url,
)
from app.models.admin_telemetry import (
    AgentHandoff,
    AgentHttpExchange,
    AgentOutput,
    AuditLog,
)
from app.scanners.agent_context import DiscoveredAsset
from app.scanners.agent_result import AgentResult
from app.scanners.registry import AGENT_REGISTRY, AgentDefinition

_current_agent_ctx: contextvars.ContextVar[tuple[str, str, int] | None] = contextvars.ContextVar(
    "penturion_current_agent",
    default=None,
)

_buffer_lock = threading.Lock()
_exchange_buffers: dict[tuple[str, str], list[CapturedExchange]] = {}
_tool_output_buffers: dict[tuple[str, str], list[str]] = {}


@dataclass(frozen=True)
class CapturedExchange:
    attempt_number: int
    method: str
    url: str
    request_headers: dict[str, str]
    request_body_compressed: bytes | None
    request_truncated: bool
    response_status: int | None
    response_headers: dict[str, str]
    response_body_compressed: bytes | None
    response_truncated: bool
    duration_ms: int | None


def set_current_agent(scan_id: str, agent_id: str, attempt_number: int = 1) -> contextvars.Token:
    """Bind the active (scan_id, agent_id, attempt_number) to the current execution context."""
    return _current_agent_ctx.set((scan_id, agent_id, attempt_number))


def reset_current_agent(token: contextvars.Token) -> None:
    """Restore the previous execution context."""
    _current_agent_ctx.reset(token)


def get_current_agent() -> tuple[str, str, int] | None:
    """Return the active (scan_id, agent_id, attempt_number), if any."""
    return _current_agent_ctx.get()


def record_http_exchange(
    *,
    method: str,
    url: str,
    request_headers: Mapping[str, str] | None = None,
    request_body: str | bytes | None = None,
    response_status: int | None = None,
    response_headers: Mapping[str, str] | None = None,
    response_body: str | bytes | None = None,
    duration_ms: int | None = None,
    scan_id: str | None = None,
    agent_id: str | None = None,
    attempt_number: int | None = None,
) -> None:
    """Redact, compress, and buffer an HTTP exchange for the active agent."""
    active = _current_agent_ctx.get()
    eff_scan_id = scan_id or (active[0] if active else None)
    eff_agent_id = agent_id or (active[1] if active else None)
    eff_attempt = attempt_number if attempt_number is not None else (active[2] if active else 1)
    if not eff_scan_id or not eff_agent_id:
        return

    req_body_str = (
        request_body.decode("utf-8", errors="replace")
        if isinstance(request_body, (bytes, bytearray))
        else (request_body or "")
    )
    resp_body_str = (
        response_body.decode("utf-8", errors="replace")
        if isinstance(response_body, (bytes, bytearray))
        else (response_body or "")
    )

    req_comp, req_trunc = compress_and_limit(req_body_str)
    resp_comp, resp_trunc = compress_and_limit(resp_body_str)

    item = CapturedExchange(
        attempt_number=eff_attempt,
        method=method.upper()[:16],
        url=redact_url(url),
        request_headers=redact_headers(request_headers),
        request_body_compressed=req_comp,
        request_truncated=req_trunc,
        response_status=response_status,
        response_headers=redact_headers(response_headers),
        response_body_compressed=resp_comp,
        response_truncated=resp_trunc,
        duration_ms=duration_ms,
    )
    key = (eff_scan_id, eff_agent_id)
    with _buffer_lock:
        _exchange_buffers.setdefault(key, []).append(item)


def record_tool_output(
    text: str,
    *,
    scan_id: str | None = None,
    agent_id: str | None = None,
) -> None:
    """Buffer redacted subprocess/tool output for the active agent."""
    if not text:
        return
    active = _current_agent_ctx.get()
    eff_scan_id = scan_id or (active[0] if active else None)
    eff_agent_id = agent_id or (active[1] if active else None)
    if not eff_scan_id or not eff_agent_id:
        return
    key = (eff_scan_id, eff_agent_id)
    with _buffer_lock:
        _tool_output_buffers.setdefault(key, []).append(redact_text(text))


def pop_agent_telemetry(scan_id: str, agent_id: str) -> tuple[list[CapturedExchange], str]:
    """Drain buffered HTTP exchanges and tool output for (scan_id, agent_id)."""
    key = (scan_id, agent_id)
    with _buffer_lock:
        exchanges = _exchange_buffers.pop(key, [])
        tool_chunks = _tool_output_buffers.pop(key, [])
    return exchanges, "\n".join(tool_chunks).strip()


def persist_agent_telemetry(
    db: Session,
    *,
    scan_id: str,
    agent_id: str,
    agent_res: AgentResult,
    attempt_number: int = 1,
) -> None:
    """Persist buffered HTTP exchanges and agent output/findings for one agent run."""
    exchanges, tool_output = pop_agent_telemetry(scan_id, agent_id)
    for ex in exchanges:
        db.add(
            AgentHttpExchange(
                scan_id=scan_id,
                agent_id=agent_id,
                attempt_number=ex.attempt_number,
                method=ex.method,
                url=ex.url,
                request_headers=ex.request_headers,
                request_body_compressed=ex.request_body_compressed,
                request_truncated=ex.request_truncated,
                response_status=ex.response_status,
                response_headers=ex.response_headers,
                response_body_compressed=ex.response_body_compressed,
                response_truncated=ex.response_truncated,
                duration_ms=ex.duration_ms,
            )
        )

    parsed_findings = [
        redact_json(
            {
                "title": f.title,
                "severity": f.severity,
                "description": f.description,
                "evidence": dict(f.evidence),
                "remediation": f.remediation,
            }
        )
        for f in agent_res.findings
    ]
    if not tool_output:
        summary_payload = {
            "status": "completed"
            if (agent_res.success and (agent_res.findings or agent_res.asset_candidates or agent_res.dns_records))
            else ("no_results" if agent_res.success else "failed"),
            "reason": agent_res.metadata.get("status_reason")
            or agent_res.error
            or (
                f"Discovered {len(agent_res.asset_candidates)} assets, {len(agent_res.findings)} findings, {len(agent_res.dns_records)} DNS records"
                if agent_res.success
                else "Agent failed"
            ),
            "metadata": redact_json(dict(agent_res.metadata)),
            "assets_discovered": [redact_url(c.value) for c in agent_res.asset_candidates[:50]],
            "dns_records_count": len(agent_res.dns_records),
            "findings": parsed_findings,
        }
        tool_output = json.dumps(summary_payload, indent=2, default=str)
    elif parsed_findings:
        tool_output = f"{tool_output}\n\n{json.dumps({'findings': parsed_findings}, indent=2, default=str)}"

    raw_comp, raw_trunc = compress_and_limit(tool_output)
    db.add(
        AgentOutput(
            scan_id=scan_id,
            agent_id=agent_id,
            attempt_number=attempt_number,
            raw_tool_output_compressed=raw_comp,
            raw_output_truncated=raw_trunc,
            parsed_findings=parsed_findings,
            error_detail=redact_text(agent_res.error) if agent_res.error else None,
        )
    )


def persist_handoffs_for_batch(
    db: Session,
    *,
    scan_id: str,
    batch_agent_ids: Sequence[str],
    available_assets: Sequence[DiscoveredAsset],
    registry: Mapping[str, AgentDefinition] | None = None,
) -> None:
    """Record data handoffs from upstream dependency agents into each agent in the batch."""
    reg = registry or AGENT_REGISTRY
    for target_agent in batch_agent_ids:
        agent_def = reg.get(target_agent)
        if not agent_def:
            continue
        for source_agent in agent_def.dependencies:
            matching = [a for a in available_assets if a.source_agent == source_agent]
            if not matching:
                continue
            data_types = sorted({a.asset_type for a in matching})
            data_type_label = ", ".join(data_types) if data_types else "assets"
            from app.scanners.checks._http_helper import normalize_url_with_port

            deduped_values = list(
                dict.fromkeys(
                    redact_url(normalize_url_with_port(a.value))
                    if a.value.startswith(("http://", "https://"))
                    else redact_url(a.value)
                    for a in matching
                )
            )
            preview_lines = deduped_values[:100]
            if len(deduped_values) > 100:
                preview_lines.append(f"... ({len(deduped_values)} unique items in total)")
            payload_comp, payload_trunc = compress_and_limit("\n".join(preview_lines))
            db.add(
                AgentHandoff(
                    scan_id=scan_id,
                    source_agent=source_agent,
                    target_agent=target_agent,
                    data_type=data_type_label[:80],
                    item_count=len(deduped_values),
                    payload_compressed=payload_comp,
                    payload_truncated=payload_trunc,
                )
            )


def record_audit_log(
    db: Session,
    *,
    user_id: str | None,
    user_email: str,
    action: str,
    target_item: str,
    ip_address: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditLog:
    """Append an immutable audit log entry."""
    entry = AuditLog(
        user_id=user_id,
        user_email=user_email,
        action=action[:40],
        target_item=redact_text(target_item),
        ip_address=ip_address,
        metadata_json=redact_json(metadata or {}),
    )
    db.add(entry)
    return entry


def purge_expired_raw_data(db: Session, retention_days: int | None = None) -> dict[str, int]:
    """Delete raw exchanges, outputs, and handoffs older than retention_days."""
    days = retention_days if retention_days is not None else settings.raw_data_retention_days
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, int(days)))
    ex_res = db.execute(delete(AgentHttpExchange).where(AgentHttpExchange.created_at < cutoff))
    out_res = db.execute(delete(AgentOutput).where(AgentOutput.created_at < cutoff))
    hand_res = db.execute(delete(AgentHandoff).where(AgentHandoff.created_at < cutoff))
    db.commit()
    return {
        "exchanges_deleted": ex_res.rowcount or 0,
        "outputs_deleted": out_res.rowcount or 0,
        "handoffs_deleted": hand_res.rowcount or 0,
    }
