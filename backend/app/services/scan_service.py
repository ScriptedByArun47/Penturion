
"""Business logic for authorized scan management."""


from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.models.project import Project
from app.models.scan import Scan
from app.models.target import Target
from app.scanners.base import ScannerResult

import ipaddress
import json
import logging
logger = logging.getLogger(__name__)

from collections.abc import Callable

from app.config import settings
from app.core.database import SessionLocal
from app.scanners.heartbeat import ScanHeartbeatKeeper

from app.models.finding import Finding
from app.models.agent_execution import AgentExecution
from app.models.user_settings import UserSettings
from app.evidence.store import save_finding_evidence
from app.findings.cvss import calculate_cvss31_base_score, default_cvss_for_severity
from app.scanners.adapters.http_scanner import HTTPScanner
from app.scanners.orchestrator import AgentOrchestrator
from app.scanners.rate_limiter import TokenBucketRequestLimiter
from app.scanners.registry import AGENT_REGISTRY
from app.scanners.recon.crtsh_provider import CrtShSubdomainProvider

from app.scanners.agent_context import (
    AgentExecutionContext,
    DiscoveredAsset as AgentDiscoveredAsset,
)

from app.scanners.executor import AgentExecutionCancelled
from app.scanners.recon.subdomain_discovery import SubdomainDiscoveryAgent
from app.services.discovered_asset_service import persist_discovered_assets

from app.models.discovered_asset import DiscoveredAsset as DiscoveredAssetModel
from app.scanners.recon.dns_enumeration import DNSEnumerationAgent
from app.scanners.recon.dns_provider import DNSRecordProvider
from app.services.dns_record_service import (
    persist_dns_records,
    validate_dns_scan_access,
)

from app.models.authorization import AuthorizationRequest
from app.scanners.scope import (
    ScopeValidationError,
    host_matches_domain,
    normalize_hostname,
    validate_target_in_scope,
)


from app.services.authorization_scope import (
    AuthorizationScopeError,
    validate_authorization_scope,
)




ALLOWED_SCAN_TRANSITIONS = {
    "queued": {"running", "failed", "cancelled"},
    "running": {"completed", "failed", "cancelled"},
    "completed": set(),
    "failed": set(),
    "cancelled": set(),
}

def create_dns_record_provider():
    """Create the production DNS record provider."""
    return DNSRecordProvider()

class ScanLifecycleError(Exception):
    """Raised when a scan lifecycle transition is invalid."""

class ScanCancellationRequested(ScanLifecycleError):
    """Raised when cancellation wins the scan completion race."""

class ScanAuthorizationError(Exception):
    """Raised when a scan request is not authorized."""
def validate_approved_scope(
    request: AuthorizationRequest,
    target: Target,
) -> None:
    """Verify that an approved request is valid, unexpired, and covers the target."""

    # 1. Verify approval status.
    if request.status != "approved":
        raise ScanAuthorizationError(
            "The authorization request is not approved"
        )

    # 2. Reject expired authorization.
    if request.expires_at is not None:
        expires_at = request.expires_at

        # SQLite may return naive datetimes even when timezone=True.
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)

        if expires_at <= datetime.now(timezone.utc):
            raise ScanAuthorizationError(
                "Authorization has expired; scan execution denied"
            )

    # 3. Verify that authorization belongs to this target.
    if request.target_id != target.id:
        raise ScanAuthorizationError(
            "Authorization request does not belong to this target"
        )

    # 4. Validate the approved scope.
    try:
        canonical_scope = validate_authorization_scope(
            requested_scope=request.requested_scope,
            target_value=target.value,
            target_type=target.target_type,
        )

        entries = json.loads(canonical_scope)

        if target.target_type == "domain":
            # Every entry has already been validated as belonging
            # to the registered root domain.
            # Narrow scopes are valid even when the root is not included.
            covered = bool(entries)

        elif target.target_type == "ip":
            target_ip = ipaddress.ip_address(target.value)

            covered = any(
                ipaddress.ip_address(entry) == target_ip
                for entry in entries
            )

        elif target.target_type == "url":
            covered = False

            for entry in entries:
                try:
                    validate_target_in_scope(
                        target.value,
                        entry,
                        "url",
                    )
                    covered = True
                    break
                except ScopeValidationError:
                    continue

        else:
            raise ScanAuthorizationError(
                "Unsupported target type"
            )

    except (
        AuthorizationScopeError,
        ScopeValidationError,
        ValueError,
    ) as exc:
        raise ScanAuthorizationError(
            "Authorization scope validation failed"
        ) from exc

    # 5. Reject targets outside the approved scope.
    if not covered:
        raise ScanAuthorizationError(
            "The approved scope does not cover the scan target"
        )


def validate_scan_authorization(
    db: Session,
    target_id: str,
    owner_id: str,
    authorization_request_id: str,
) -> Target:
    """Verify target ownership and authorization before scanning."""

    statement = (
        select(Target)
        .join(Project, Target.project_id == Project.id)
        .where(
            Target.id == target_id,
            Project.owner_id == owner_id,
        )
    )

    target = db.scalars(statement).first()

    if target is None:
        raise ScanAuthorizationError(
            "Target not found or access denied"
        )

    if target.authorization_status != "approved":
        raise ScanAuthorizationError(
            "Target authorization must be approved before scanning"
        )

    authorization_request = db.scalars(
        select(AuthorizationRequest).where(
            AuthorizationRequest.id == authorization_request_id,
            AuthorizationRequest.target_id == target.id,
        )
    ).first()

    if authorization_request is None:
        raise ScanAuthorizationError(
            "Authorization request not found for this target"
        )

    validate_approved_scope(
        request=authorization_request,
        target=target,
    )

    return target

def validate_scan_for_execution(
    db: Session,
    scan_id: str,
) -> Scan | None:
    """Revalidate authorization before a claimed scan can execute.

    Returns None if the scan does not exist.
    Raises ScanAuthorizationError if authorization is no longer valid.
    Scanner network execution remains disabled.
    """

    statement = (
        select(Scan)
        .join(Target, Scan.target_id == Target.id)
        .join(Project, Target.project_id == Project.id)
        .where(Scan.id == scan_id)
    )

    scan = db.scalars(statement).first()

    if scan is None:
        return None

    if scan.status != "running":
        raise ScanLifecycleError(
            "Only running scans can be validated for execution"
        )

    # Verify that the requester matches the scan's recorded requester.
    if scan.requested_by != scan.requester.id:
        raise ScanAuthorizationError(
            "Scan requester does not match the scan owner"
        )

    # Verify that the target still belongs to the requesting user.
    if scan.target.project.owner_id != scan.requested_by:
        raise ScanAuthorizationError(
            "Target ownership has changed; execution denied"
        )

    # Require a specific authorization request for this scan.
    if scan.authorization_request_id is None:
        raise ScanAuthorizationError(
            "Scan has no associated authorization request"
        )

    authorization_request = db.scalars(
        select(AuthorizationRequest).where(
            AuthorizationRequest.id == scan.authorization_request_id,
            AuthorizationRequest.target_id == scan.target_id,
        )
    ).first()

    if authorization_request is None:
        raise ScanAuthorizationError(
            "Authorization request is no longer valid"
        )

    # Both the request and target must remain approved.
    if authorization_request.status != "approved":
        raise ScanAuthorizationError(
            "Target authorization is no longer approved"
        )

    if scan.target.authorization_status != "approved":
        raise ScanAuthorizationError(
            "Target authorization is no longer approved"
        )

    # Revalidate the approved scope against the current target.
    try:
        validate_approved_scope(
            request=authorization_request,
            target=scan.target,
        )
    except ScanAuthorizationError:
        raise

    return scan




def _scan_auth_path(scan_id: str) -> Path:
    return Path(settings.data_dir) / "scan_auth" / f"{scan_id}.json"


def _save_scan_auth(
    scan_id: str,
    auth_headers: dict[str, str] | None,
    secondary_auth_headers: dict[str, str] | None,
    login_config: dict[str, str] | None = None,
    crawl_depth: int | None = None,
    max_crawl_urls: int | None = None,
) -> None:
    payload: dict[str, object] = {}
    if auth_headers:
        payload["auth_headers"] = {str(k): str(v) for k, v in auth_headers.items() if str(k).strip()}
    if secondary_auth_headers:
        payload["secondary_auth_headers"] = {
            str(k): str(v) for k, v in secondary_auth_headers.items() if str(k).strip()
        }
    if login_config and login_config.get("login_url"):
        payload["login_config"] = dict(login_config)
    if crawl_depth is not None:
        payload["crawl_depth"] = max(1, min(5, int(crawl_depth)))
    if max_crawl_urls is not None:
        payload["max_crawl_urls"] = max(10, min(500, int(max_crawl_urls)))
    if not payload:
        return
    path = _scan_auth_path(scan_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _perform_form_login(
    login_config: dict[str, str],
    *,
    authorized_value: str,
    target_type: str,
    timeout_seconds: float,
    client_factory: Callable[[float], object] | None = None,
) -> str | None:
    """Perform scope-validated form login (preserving hidden CSRF fields) and return Cookie header."""
    from urllib.parse import urljoin

    from app.scanners.recon.parameter_discovery import extract_html_inputs
    from app.scanners.transport.pinned_http import create_pinned_client

    login_url = str(login_config.get("login_url") or "").strip()
    username = str(login_config.get("username") or "")
    password = str(login_config.get("password") or "")
    user_field = str(login_config.get("username_field") or "username")
    pass_field = str(login_config.get("password_field") or "password")
    if not login_url or not username or not password:
        return None

    try:
        validate_target_in_scope(login_url, authorized_value, target_type)
    except ScopeValidationError:
        logger.warning("Form login URL rejected as out-of-scope: %s", login_url)
        return None

    factory = client_factory or (lambda t: create_pinned_client(timeout=t))
    client = factory(min(15.0, float(timeout_seconds)))
    try:
        get_resp = client.get(login_url, follow_redirects=True)
        form_data: dict[str, str] = {}
        post_url = login_url

        if get_resp.status_code < 400 and get_resp.text:
            _, forms = extract_html_inputs(get_resp.text)
            for form in forms:
                if form.method == "POST" or any(f.input_type == "password" for f in form.fields):
                    if form.action:
                        candidate_action = urljoin(login_url, form.action)
                        try:
                            validate_target_in_scope(candidate_action, authorized_value, target_type)
                            post_url = candidate_action
                        except ScopeValidationError:
                            pass
                    for field in form.fields:
                        if field.input_type in {"hidden", "submit"}:
                            form_data[field.name] = field.default_value
                        elif field.input_type == "password":
                            pass_field = field.name
                        elif any(h in field.name.lower() for h in ("user", "email", "login")) and user_field == "username":
                            user_field = field.name
                    break

        form_data[user_field] = username
        form_data[pass_field] = password
        client.post(post_url, data=form_data, follow_redirects=True)

        cookie_pairs = [f"{k}={v}" for k, v in client.cookies.items()]
        return "; ".join(cookie_pairs) if cookie_pairs else None
    except Exception as exc:
        logger.warning("Form login failed for %s: %s", login_url, exc)
        return None
    finally:
        client.close()


def _load_scan_auth(scan_id: str) -> dict[str, object]:
    path = _scan_auth_path(scan_id)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}
    finally:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def create_scan(
    db: Session,
    target_id: str,
    owner_id: str,
    authorization_request_id: str,
    scan_type: str = "full",
    auth_headers: dict[str, str] | None = None,
    secondary_auth_headers: dict[str, str] | None = None,
    login_config: dict[str, str] | None = None,
    crawl_depth: int = 2,
    max_crawl_urls: int = 100,
) -> Scan:
    """Create a queued scan only for an authorized target."""

    # Enforce an allowlist rather than accepting arbitrary scan types.
    allowed_scan_types = {"web", "full"}

    if scan_type not in allowed_scan_types:
        raise ValueError("Unsupported scan type")

    target = validate_scan_authorization(
        db=db,
        target_id=target_id,
        owner_id=owner_id,
        authorization_request_id=authorization_request_id,
    )

    scan = Scan(
        target_id=target.id,
        authorization_request_id=authorization_request_id,
        requested_by=owner_id,
        scan_type=scan_type,
        status="queued",
    )

    try:
        db.add(scan)
        db.commit()
        db.refresh(scan)
    except Exception:
        db.rollback()
        raise

    if auth_headers or secondary_auth_headers or login_config or crawl_depth != 2 or max_crawl_urls != 100:
        _save_scan_auth(
            scan.id,
            auth_headers,
            secondary_auth_headers,
            login_config,
            crawl_depth=crawl_depth,
            max_crawl_urls=max_crawl_urls,
        )

    return scan

def list_scans(
    db: Session,
    owner_id: str,
    include_all: bool = False,
) -> list[Scan]:
    """Return scans requested by the specified user (or all for reviewers)."""

    statement = select(Scan)
    if not include_all:
        statement = statement.where(Scan.requested_by == owner_id)
    statement = statement.order_by(Scan.created_at.desc())

    return list(db.scalars(statement).all())


def get_scan(
    db: Session,
    scan_id: str,
    owner_id: str,
    include_all: bool = False,
) -> Scan | None:
    """Return a scan if owned by the specified user (or any scan for reviewers)."""

    statement = select(Scan).where(Scan.id == scan_id)
    if not include_all:
        statement = statement.where(Scan.requested_by == owner_id)

    return db.scalars(statement).first()

def request_scan_cancellation(
    db: Session,
    scan_id: str,
    owner_id: str,
) -> Scan | None:
    """Request cancellation of an owned scan."""

    scan = get_scan(
        db=db,
        scan_id=scan_id,
        owner_id=owner_id,
    )

    if scan is None:
        return None

    if scan.status == "cancelled":
        return scan

    if (scan.status == "running" and scan.cancel_requested_at is not None):
        return scan

    if scan.status in {"completed", "failed"}:
        raise ScanLifecycleError( f"Cannot cancel a scan with status '{scan.status}'")

    now = datetime.now(timezone.utc)

    try:
        if scan.status == "queued":
            statement = (
                update(Scan)
                .where(
                    Scan.id == scan_id,
                    Scan.requested_by == owner_id,
                    Scan.status == "queued",
                )
                .values(
                    status="cancelled",
                    cancel_requested_at=now,
                    completed_at=now,
                    error_message=None,
                )
            )
        elif scan.status == "running":
            statement = (
                update(Scan)
                .where(
                    Scan.id == scan_id,
                    Scan.requested_by == owner_id,
                    Scan.status == "running",
                    Scan.cancel_requested_at.is_(None),
                )
                .values(cancel_requested_at=now)
            )
        else:
            raise ScanLifecycleError(
                f"Cannot cancel a scan with status '{scan.status}'"
            )

        result = db.execute(
            statement.execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            db.rollback()

            # Another request may have cancelled it concurrently.
            current_scan = get_scan(
                db=db,
                scan_id=scan_id,
                owner_id=owner_id,
            )

            if current_scan is not None:
                if current_scan.status == "cancelled":
                    return current_scan

                if (
                    current_scan.status == "running"
                    and current_scan.cancel_requested_at is not None
                ):
                    return current_scan



            raise ScanLifecycleError(
                "Scan state changed while cancellation was requested"
            )

        db.commit()
        db.expire_all()

        updated_scan = get_scan(
            db=db,
            scan_id=scan_id,
            owner_id=owner_id,
        )

        return updated_scan

    except Exception:
        db.rollback()
        raise

def claim_next_scan(
    db: Session,
    worker_id: str | None = None,
    lease_seconds: int = 60,
) -> Scan | None:
    """Atomically claim one queued scan and assign a worker lease.

    Scanner execution remains disabled.
    """

    if lease_seconds <= 0:
        raise ValueError("lease_seconds must be greater than zero")

    worker_id = worker_id or str(uuid4())

    if not worker_id.strip() or len(worker_id) > 100:
        raise ValueError("worker_id must contain 1-100 characters")

    now = datetime.now(timezone.utc)
    lease_expiry = now + timedelta(seconds=lease_seconds)

    try:
        candidate = db.scalars(
            select(Scan)
            .where(Scan.status == "queued")
            .order_by(Scan.created_at.asc(), Scan.id.asc())
            .limit(1)
        ).first()

        if candidate is None:
            return None

        result = db.execute(
            update(Scan)
            .where(
                Scan.id == candidate.id,
                Scan.status == "queued",
            )
            .values(
                status="running",
                started_at=now,
                last_heartbeat_at=now,
                worker_id=worker_id,
                lease_expires_at=lease_expiry,
                error_message=None,
            )
            .execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            db.rollback()
            return None

        scan_id = candidate.id
        db.commit()
        db.expire_all()

        return db.get(Scan, scan_id)

    except Exception:
        db.rollback()
        raise


def transition_scan(
    db: Session,
    scan_id: str,
    owner_id: str,
    new_status: str,
    error_message: str | None = None,
) -> Scan | None:
    """Atomically transition an owned scan to a valid lifecycle status.

    Returns None if the scan does not exist or is not owned by the user.
    Raises ScanLifecycleError for invalid or concurrent transitions.
    """

    if new_status not in ALLOWED_SCAN_TRANSITIONS:
        raise ScanLifecycleError("Unsupported scan status")

    if new_status == "failed":
        if not error_message or not error_message.strip():
            raise ScanLifecycleError(
                "An error message is required for failed scans"
            )
        error_message = error_message.strip()
    else:
        error_message = None

    scan = get_scan(
        db=db,
        scan_id=scan_id,
        owner_id=owner_id,
    )

    if scan is None:
        return None

    current_status = scan.status

    if new_status not in ALLOWED_SCAN_TRANSITIONS.get(
        current_status, set()
    ):
        raise ScanLifecycleError(
            f"Cannot transition scan from '{current_status}' "
            f"to '{new_status}'"
        )

    now = datetime.now(timezone.utc)

    values = {
        "status": new_status,
        "error_message": error_message,
    }

    if new_status == "running":
        values["started_at"] = now

    if new_status in {"completed", "failed"}:
        values["completed_at"] = now

    # Only update if the owner and original status still match.
    # This prevents two workers from successfully claiming the same
    # queued scan.
    from sqlalchemy import update

    statement = (
        update(Scan)
        .where(
            Scan.id == scan_id,
            Scan.requested_by == owner_id,
            Scan.status == current_status,
        )
        .values(**values)
        .execution_options(synchronize_session=False)
    )

    try:
        result = db.execute(statement)

        if result.rowcount != 1:
            db.rollback()
            raise ScanLifecycleError(
                "Scan status changed concurrently; reload and retry"
            )

        db.commit()

        # Clear stale ORM objects and fetch the updated database state.
        db.expire_all()

        return get_scan(
            db=db,
            scan_id=scan_id,
            owner_id=owner_id,
        )

    except Exception:
        db.rollback()
        raise


def create_subdomain_discovery_provider():
    """Create the production passive subdomain discovery provider."""
    return CrtShSubdomainProvider()


def _load_scan_limits(db: Session, user_id: str) -> tuple[int, int, int]:
    """Return (requests_per_second, http_timeout_seconds, retries) for user."""
    try:
        settings_row = db.get(UserSettings, user_id)
    except Exception:
        return 10, 30, 2
    if settings_row is None:
        return 10, 30, 2
    return (
        max(1, int(settings_row.requests_per_second or 10)),
        max(1, int(settings_row.http_timeout_seconds or 30)),
        max(0, int(settings_row.retries if settings_row.retries is not None else 2)),
    )


def process_next_scan(
    db: Session,
    heartbeat_session_factory: Callable[[], Session] | None = None,
) -> Scan | None:
    """Claim, authorize, execute and persist one HTTP scan."""

    scan = claim_next_scan(db)

    if scan is None:
        return None

    worker_id = scan.worker_id

    if not worker_id:
        raise ScanLifecycleError(
            "Claimed scan has no assigned worker"
        )

    scan_id = scan.id
    keeper = None

    try:
        # 1. Revalidate authorization and target scope.
        validated_scan = validate_scan_for_execution(
            db=db,
            scan_id=scan_id,
        )

        if validated_scan is None:
            raise ScanAuthorizationError(
                "Scan disappeared during authorization validation"
            )

        target = validated_scan.target
        rps_limit, http_timeout_sec, retry_limit = _load_scan_limits(
            db,
            validated_scan.requested_by,
        )
        request_limiter = TokenBucketRequestLimiter(requests_per_second=rps_limit)
        scan_auth = _load_scan_auth(scan_id)
        effective_auth: dict[str, str] = dict(
            scan_auth.get("auth_headers") or target.auth_headers or {}  # type: ignore[arg-type]
        )
        effective_sec_auth = scan_auth.get("secondary_auth_headers")
        login_cfg = scan_auth.get("login_config")
        if isinstance(login_cfg, dict) and login_cfg.get("login_url"):
            auth_scope_val = target.value
            cookie_header = _perform_form_login(
                login_cfg,  # type: ignore[arg-type]
                authorized_value=auth_scope_val,
                target_type=target.target_type,
                timeout_seconds=float(http_timeout_sec),
            )
            if cookie_header:
                existing_cookie = effective_auth.get("Cookie", "").strip()
                effective_auth["Cookie"] = (
                    f"{existing_cookie}; {cookie_header}" if existing_cookie else cookie_header
                )
        scan_limits_meta = {
            "requests_per_second": rps_limit,
            "http_timeout_seconds": http_timeout_sec,
            "retries": retry_limit,
            **({"crawl_depth": scan_auth["crawl_depth"]} if "crawl_depth" in scan_auth else {}),
            **({"max_crawl_urls": scan_auth["max_crawl_urls"]} if "max_crawl_urls" in scan_auth else {}),
            **({"auth_headers": effective_auth} if effective_auth else {}),
            **({"secondary_auth_headers": effective_sec_auth} if effective_sec_auth else {}),
        }

        # Capture target information before ending the read transaction.
        target_type = target.target_type
        target_value = target.value
        
        root_domain = None
        root_domain_approved = False

        if target_type == "domain":
            root_domain = normalize_hostname(target_value)

            authorization = validated_scan.authorization_request

            canonical_scope = validate_authorization_scope(
                authorization.requested_scope,
                target_value,
                target_type,
            )

            approved_entries = json.loads(canonical_scope)

            # Exact equality is intentional: a subdomain approval
            # must not authorize scanning the registered root.
            root_domain_approved = root_domain in approved_entries

        # 2. Build the scanner input.
        if target_type == "url":
            scan_url = target_value

        elif target_type == "domain":
            hostname = normalize_hostname(target_value)
            scan_url = f"https://{hostname}/"

        else:
            raise ScanLifecycleError(
                "HTTP scanning does not support IP targets yet"
            )

        # 3. Verify that this worker owns a valid lease.
        now = datetime.now(timezone.utc)

        lease_valid = db.scalar(
            select(Scan.id).where(
                Scan.id == scan_id,
                Scan.status == "running",
                Scan.worker_id == worker_id,
                Scan.lease_expires_at > now,
            )
        )

        if lease_valid is None:
            raise ScanLifecycleError(
                "Worker lease expired before scanner execution"
            )

        # End the main session's read transaction before heartbeat writes.
        db.rollback()

        session_factory = heartbeat_session_factory or SessionLocal

        # 4. Start independent background heartbeat management.
        keeper = ScanHeartbeatKeeper(
            session_factory=session_factory,
            heartbeat_callback=update_scan_heartbeat,
            cancellation_callback=check_scan_cancellation,
            scan_id=scan_id,
            worker_id=worker_id,
            lease_seconds=60,
            heartbeat_interval=20,
        )

        keeper.start()

        # 5. Execute the HTTP scanner and stop heartbeat management.
                # 5. Run passive A01 discovery before active HTTP scanning.
        scanner_error = None
        result = None
        agent_findings: list[tuple[str, object]] = []

        try:
            if validated_scan.scan_type == "full":
                orch_target = root_domain if target_type == "domain" else scan_url
                orch_auth_value = (
                    root_domain
                    if target_type == "domain"
                    else validated_scan.target.value
                )
                orch_context = AgentExecutionContext(
                    scan_id=scan_id,
                    target=orch_target,
                    target_type=target_type,
                    authorized_value=orch_auth_value,
                    timeout_seconds=max(180, http_timeout_sec * 4),
                    cancel_event=keeper.cancel_event,
                    request_limiter=request_limiter,
                    metadata=scan_limits_meta,
                )
                persisted_agent_ids: set[str] = set()
                orch_started = datetime.now(timezone.utc)

                def _on_batch_start(batch_ids, available_assets):
                    from app.services.telemetry_service import persist_handoffs_for_batch

                    persist_handoffs_for_batch(
                        db,
                        scan_id=scan_id,
                        batch_agent_ids=batch_ids,
                        available_assets=available_assets,
                        registry=AGENT_REGISTRY,
                    )
                    db.commit()

                def _derive_exec_status(agent_res) -> tuple[str, str]:
                    if not agent_res.success:
                        return "failed", agent_res.error or "Agent execution failed"
                    explicit = str(agent_res.metadata.get("status") or "").strip().lower()
                    reason = str(agent_res.metadata.get("status_reason") or "").strip()
                    if explicit in {"completed", "no_results", "skipped", "failed"}:
                        return explicit, reason or explicit
                    has_output = bool(
                        agent_res.findings
                        or agent_res.asset_candidates
                        or agent_res.dns_records
                    )
                    if has_output:
                        return "completed", reason or "Completed with results"
                    return "no_results", reason or "Completed with 0 new assets or findings"

                def _persist_batch(batch_results, batch_started, batch_completed):
                    from app.services.telemetry_service import persist_agent_telemetry

                    for agent_id, agent_res in batch_results.items():
                        persisted_agent_ids.add(agent_id)
                        agent_def = AGENT_REGISTRY.get(agent_id)
                        exec_status, exec_reason = _derive_exec_status(agent_res)
                        db.add(
                            AgentExecution(
                                scan_id=scan_id,
                                agent_id=agent_id,
                                agent_name=agent_def.name if agent_def else agent_id,
                                attempt_number=1,
                                status=exec_status,
                                started_at=batch_started,
                                completed_at=batch_completed,
                                duration_ms=max(
                                    1,
                                    int((batch_completed - batch_started).total_seconds() * 1000),
                                ),
                                findings_count=len(agent_res.findings),
                                assets_discovered=len(agent_res.asset_candidates),
                                error_message=agent_res.error or (exec_reason if exec_status in {"no_results", "skipped"} else None),
                            )
                        )
                        persist_agent_telemetry(
                            db,
                            scan_id=scan_id,
                            agent_id=agent_id,
                            agent_res=agent_res,
                            attempt_number=1,
                        )
                    db.commit()

                orch_result = AgentOrchestrator().run(
                    orch_context,
                    on_batch_start=_on_batch_start,
                    on_batch_complete=_persist_batch,
                )
                orch_completed = datetime.now(timezone.utc)
                for agent_id, agent_res in orch_result.results.items():
                    if agent_id not in persisted_agent_ids:
                        agent_def = AGENT_REGISTRY.get(agent_id)
                        db.add(
                            AgentExecution(
                                scan_id=scan_id,
                                agent_id=agent_id,
                                agent_name=agent_def.name if agent_def else agent_id,
                                attempt_number=1,
                                status="completed" if agent_res.success else "failed",
                                started_at=orch_started,
                                completed_at=orch_completed,
                                duration_ms=max(
                                    1,
                                    int((orch_completed - orch_started).total_seconds() * 1000),
                                ),
                                findings_count=len(agent_res.findings),
                                assets_discovered=len(agent_res.asset_candidates),
                                error_message=agent_res.error,
                            )
                        )
                    for item in agent_res.findings:
                        agent_findings.append((agent_id, item))
                result = ScannerResult(
                    scanner_name="orchestrator",
                    target=scan_url,
                    success=True,
                    findings=(),
                )
            elif target_type == "domain":
                context = AgentExecutionContext(
                    scan_id=scan_id,
                    target=root_domain,
                    target_type="domain",
                    authorized_value=root_domain,
                    timeout_seconds=max(120, http_timeout_sec * 2),
                    cancel_event=keeper.cancel_event,
                    request_limiter=request_limiter,
                    metadata=scan_limits_meta,
                )

                # A01: Passive subdomain discovery.
                discovery_result = SubdomainDiscoveryAgent(
                    create_subdomain_discovery_provider()
                ).execute(context)

                if not discovery_result.success:
                    result = ScannerResult(
                        scanner_name="A01",
                        target=scan_url,
                        success=False,
                        error=discovery_result.error,
                    )
                else:
                    # Persist discovered assets and their scope status.
                    persisted_assets = persist_discovered_assets(
                        db=db,
                        scan_id=scan_id,
                        worker_id=worker_id,
                        hostnames=[
                            candidate.value
                            for candidate in discovery_result.asset_candidates
                        ],
                    )
                    db.commit()

                    if keeper.cancel_event.is_set():
                        raise AgentExecutionCancelled(
                            "DNS enumeration was cancelled."
                        )

                    # Revalidate authorization and worker lease before A02.
                    root_domain = validate_dns_scan_access(
                        db,
                        scan_id,
                        worker_id,
                    )

                    # Only pass persisted, in-scope subdomains to A02.
                    agent_assets = tuple(
                        AgentDiscoveredAsset(
                            value=asset.value,
                            asset_type=asset.asset_type,
                            source_agent=asset.source_agent,
                            discovered_at=asset.discovered_at,
                            metadata=asset.metadata_json or {},
                            asset_id=asset.id,
                            scope_status=asset.scope_status,
                        )
                        for asset in persisted_assets
                        if asset.asset_type == "subdomain"
                        and asset.scope_status == "in_scope"
                    )

                    dns_context = AgentExecutionContext(
                        scan_id=scan_id,
                        target=root_domain,
                        target_type="domain",
                        authorized_value=root_domain,
                        timeout_seconds=max(60, http_timeout_sec),
                        cancel_event=keeper.cancel_event,
                        request_limiter=request_limiter,
                        discovered_assets=agent_assets,
                        metadata=scan_limits_meta,
                    )

                    # A02: DNS record enumeration.
                    dns_result = DNSEnumerationAgent(
                        create_dns_record_provider()
                    ).execute(dns_context)

                    if not dns_result.success:
                        result = ScannerResult(
                            scanner_name="A02",
                            target=scan_url,
                            success=False,
                            error=dns_result.error,
                        )
                    else:
                        if keeper.cancel_event.is_set():
                            raise AgentExecutionCancelled(
                                "DNS enumeration was cancelled."
                            )

                        # Revalidate access and persist DNS records.
                        validate_dns_scan_access(
                            db,
                            scan_id,
                            worker_id,
                        )

                        persisted_dns = tuple(r for r in dns_result.dns_records if r.asset_id)
                        if persisted_dns:
                            persist_dns_records(
                                db=db,
                                scan_id=scan_id,
                                worker_id=worker_id,
                                dns_records=persisted_dns,
                            )
                            db.commit()

                        if root_domain_approved:
                            # Root is explicitly approved for active testing.
                            result = HTTPScanner(
                                timeout=float(http_timeout_sec),
                                cancel_event=keeper.cancel_event,
                            ).execute(scan_url)
                        else:
                            # Narrow scope: never actively scan the root.
                            result = ScannerResult(
                                scanner_name="A02",
                                target=scan_url,
                                success=True,
                                findings=(),
                            )

            else:
                # Preserve existing URL-target scanning.
                result = HTTPScanner(
                    timeout=float(http_timeout_sec),
                    cancel_event=keeper.cancel_event,
                ).execute(scan_url)

        except Exception as exc:
            scanner_error = exc

        finally:
            stopped = keeper.stop(timeout=5)

        if not stopped:
            raise ScanLifecycleError(
                "Heartbeat thread did not stop within the allowed time"
            )

    # 6. Refuse to continue if lease ownership was lost.
        if keeper.lease_lost:
            raise ScanLifecycleError(
                keeper.failure_reason or "Worker lease was lost"
            )

        if keeper.cancellation_requested:
            return cancel_running_scan(
                db=db,
                scan_id=scan_id,
                worker_id=worker_id,
            )

        if scanner_error is not None:
            raise scanner_error




        # Check the current lease again. This also protects short scans
        # that finish before the first periodic heartbeat.
        now = datetime.now(timezone.utc)

        lease_valid = db.scalar(
            select(Scan.id).where(
                Scan.id == scan_id,
                Scan.status == "running",
                Scan.worker_id == worker_id,
                Scan.lease_expires_at > now,
            )
        )

        if lease_valid is None:
            raise ScanLifecycleError(
                "Worker lease expired during scanner execution"
            )

        # 7. Handle scanner failure.
        if not result.success:
            return fail_running_scan(
                db=db,
                scan_id=scan_id,
                error_message=result.error or "HTTP scanner failed",
                worker_id=worker_id,
            )

        # 8. Validate and persist findings.
        allowed_severities = {
            "informational",
            "low",
            "medium",
            "high",
            "critical",
        }

        persisted_findings: list[Finding] = []
        for scanner_label, item in [
            *((result.scanner_name, f) for f in result.findings),
            *agent_findings,
        ]:
            severity = item.severity.lower()

            if severity not in allowed_severities:
                raise ValueError(
                    "Scanner returned an unsupported severity"
                )

            raw_vector = (
                item.evidence.get("cvss_vector")
                if isinstance(item.evidence, dict)
                else None
            )
            if isinstance(raw_vector, str) and raw_vector.startswith("CVSS:3.1/"):
                try:
                    cvss_score = calculate_cvss31_base_score(raw_vector)
                    cvss_vector = raw_vector
                except ValueError:
                    cvss_score, cvss_vector = default_cvss_for_severity(severity)
            else:
                cvss_score, cvss_vector = default_cvss_for_severity(severity)

            finding_obj = Finding(
                scan_id=scan_id,
                scanner_name=scanner_label,
                title=item.title,
                severity=severity,
                description=item.description,
                evidence=item.evidence,
                remediation=item.remediation,
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
            )
            db.add(finding_obj)
            persisted_findings.append(finding_obj)

        if persisted_findings:
            db.flush()
            for finding_obj in persisted_findings:
                save_finding_evidence(
                    scan_id=scan_id,
                    finding_id=finding_obj.id,
                    payload={
                        "finding_id": finding_obj.id,
                        "scan_id": scan_id,
                        "scanner_name": finding_obj.scanner_name,
                        "title": finding_obj.title,
                        "severity": finding_obj.severity,
                        "cvss_score": finding_obj.cvss_score,
                        "cvss_vector": finding_obj.cvss_vector,
                        "evidence": finding_obj.evidence,
                    },
                )

        # 9. Complete the scan.
        # Findings and completion remain in one transaction.
        return complete_running_scan(
            db=db,
            scan_id=scan_id,
            worker_id=worker_id,
        )

    except ScanAuthorizationError as exc:
        return fail_running_scan(
            db=db,
            scan_id=scan_id,
            error_message=str(exc),
            worker_id=worker_id,
        )

    except ScanCancellationRequested:
        db.rollback()

        return cancel_running_scan(
            db=db,
            scan_id=scan_id,
            worker_id=worker_id,
        )
    except ScanLifecycleError:
        db.rollback()
        raise

    except Exception:
        db.rollback()

        return fail_running_scan(
            db=db,
            scan_id=scan_id,
            error_message=(
                "Unexpected worker error during HTTP scanning"
            ),
            worker_id=worker_id,
        )

    finally:
       if keeper is not None:
            if not keeper.stop(timeout=5):
                logger.error(
                    "Heartbeat thread did not stop: scan_id=%s",
                    scan_id,
                )


def fail_running_scan(
    db: Session,
    scan_id: str,
    error_message: str,
    worker_id: str,
) -> Scan:
    """Fail a running scan only if the worker owns a valid lease."""

    message = error_message.strip() or "Unexpected worker error"
    now = datetime.now(timezone.utc)

    if not worker_id.strip() or len(worker_id) > 100:
        raise ValueError("worker_id must contain 1-100 characters")

    try:
        result = db.execute(
            update(Scan)
            .where(
                Scan.id == scan_id,
                Scan.status == "running",
                Scan.worker_id == worker_id,
                Scan.lease_expires_at > now,
            )
            .values(
                status="failed",
                error_message=message[:2000],
                completed_at=now,
                worker_id=None,
                lease_expires_at=None,
            )
            .execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            raise ScanLifecycleError(
                "Could not fail scan: worker ownership or lease is invalid"
            )

        db.commit()
        db.expire_all()

        scan = db.get(Scan, scan_id)

        if scan is None:
            raise ScanLifecycleError(
                "Scan could not be retrieved after failure update"
            )

        return scan

    except Exception:
        db.rollback()
        raise

def complete_running_scan(
    db: Session,
    scan_id: str,
    worker_id: str,
) -> Scan:
    """Complete a running scan only if the worker owns a valid lease."""

    if not worker_id.strip() or len(worker_id) > 100:
        raise ValueError("worker_id must contain 1-100 characters")

    now = datetime.now(timezone.utc)

    try:
        result = db.execute(
            update(Scan)
            .where(
                Scan.id == scan_id,
                Scan.status == "running",
                Scan.worker_id == worker_id,
                Scan.lease_expires_at > now,
                Scan.cancel_requested_at.is_(None),
            )
            .values(
                status="completed",
                completed_at=now,
                error_message=None,
                worker_id=None,
                lease_expires_at=None,
            )
            .execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            cancellation_requested = db.scalar(
                select(Scan.cancel_requested_at).where(
                    Scan.id == scan_id,
                    Scan.status == "running",
                    Scan.worker_id == worker_id,
                    Scan.lease_expires_at > now,
                )
            )

            if cancellation_requested is not None:
                raise ScanCancellationRequested(
                    "Scan cancellation was requested before completion"
                )

            raise ScanLifecycleError(
                "Could not complete scan: worker ownership or lease is invalid"
            )

        db.commit()
        db.expire_all()

        scan = db.get(Scan, scan_id)

        if scan is None:
            raise ScanLifecycleError(
                "Scan could not be retrieved after completion"
            )

        return scan

    except Exception:
        db.rollback()
        raise
def cancel_running_scan(
    db: Session,
    scan_id: str,
    worker_id: str,
) -> Scan:
    """Finalize cancellation when the current worker owns a valid lease."""

    if not worker_id.strip() or len(worker_id) > 100:
        raise ValueError("worker_id must contain 1-100 characters")

    now = datetime.now(timezone.utc)

    try:
        result = db.execute(
            update(Scan)
            .where(
                Scan.id == scan_id,
                Scan.status == "running",
                Scan.worker_id == worker_id,
                Scan.lease_expires_at > now,
                Scan.cancel_requested_at.is_not(None),
            )
            .values(
                status="cancelled",
                completed_at=now,
                error_message=None,
                worker_id=None,
                lease_expires_at=None,
            )
            .execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            raise ScanLifecycleError(
                "Could not cancel scan: worker ownership, lease, "
                "or cancellation request is invalid"
            )

        db.commit()
        db.expire_all()

        scan = db.get(Scan, scan_id)

        if scan is None:
            raise ScanLifecycleError(
                "Scan could not be retrieved after cancellation"
            )

        return scan

    except Exception:
        db.rollback()
        raise

def recover_abandoned_scans(
    db: Session,
    timeout_minutes: int = 30,
) -> int:
    """Fail scans with expired worker leases.

    The lease expiry is authoritative; timeout_minutes is retained
    for backward compatibility and validated as a positive value.
    Returns the number of scans marked as failed.
    """

    if timeout_minutes <= 0:
        raise ValueError("timeout_minutes must be greater than zero")

    now = datetime.now(timezone.utc)

    try:
        result = db.execute(
            update(Scan)
            .where(
                Scan.status == "running",
                Scan.lease_expires_at.is_not(None),
                Scan.lease_expires_at < now,
            )
            .values(
                status="failed",
                error_message=(
                    "Scan timed out and was recovered as abandoned"
                ),
                completed_at=now,
                worker_id=None,
                lease_expires_at=None,
            )
            .execution_options(synchronize_session=False)
        )

        db.commit()
        db.expire_all()

        return result.rowcount or 0

    except Exception:
        db.rollback()
        raise

def run_worker_cycle(
    db: Session,
    timeout_minutes: int = 30,
) -> Scan | None:
    """Recover abandoned scans, then execute one queued HTTP scan."""

    recover_abandoned_scans(
        db=db,
        timeout_minutes=timeout_minutes,
    )

    return process_next_scan(db)


def update_scan_heartbeat(
    db: Session,
    scan_id: str,
    worker_id: str,
    lease_seconds: int = 60,
) -> bool:
    """Renew a scan lease only for its current, unexpired owner."""

    if lease_seconds <= 0:
        raise ValueError("lease_seconds must be greater than zero")

    if not worker_id.strip() or len(worker_id) > 100:
        raise ValueError("worker_id must contain 1-100 characters")

    now = datetime.now(timezone.utc)
    new_expiry = now + timedelta(seconds=lease_seconds)

    try:
        result = db.execute(
            update(Scan)
            .where(
                Scan.id == scan_id,
                Scan.status == "running",
                Scan.worker_id == worker_id,
                Scan.lease_expires_at > now,
            )
            .values(
                last_heartbeat_at=now,
                lease_expires_at=new_expiry,
            )
            .execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            db.rollback()
            return False

        db.commit()
        db.expire_all()
        return True

    except Exception:
        db.rollback()
        raise

def check_scan_cancellation(
    db: Session,
    scan_id: str,
    worker_id: str,
) -> bool:
    """Check cancellation for the current worker with a valid lease."""

    if not worker_id.strip() or len(worker_id) > 100:
        raise ValueError("worker_id must contain 1-100 characters")

    now = datetime.now(timezone.utc)

    try:
        cancel_requested_at = db.scalar(
            select(Scan.cancel_requested_at).where(
                Scan.id == scan_id,
                Scan.status == "running",
                Scan.worker_id == worker_id,
                Scan.lease_expires_at > now,
            )
        )

        return cancel_requested_at is not None

    except Exception:
        db.rollback()
        raise
