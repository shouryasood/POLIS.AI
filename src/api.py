"""Authenticated, tenant-scoped POLIS.AI API."""

import difflib
import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from .database import (
    AccessChangeRequest,
    AppSession,
    AuditEvent,
    AuditFinding,
    ComplianceAudit,
    CrossPolicyConflict,
    Draft,
    DriftRecord,
    Policy,
    PolicySection,
    PolicyVersion,
    PolicyVersionApprover,
    QAMessage,
    QATopic,
    Tenant,
    User,
    get_db,
    new_id,
    utc_now,
)
from .ingestion.ingestion_loader import DocumentLoader
from .ingestion.legal_splitter import LegalClauseSplitter
from .security import (
    ACCESS_LEVELS,
    ROLES,
    ROLE_ADMIN,
    ROLE_AUDITOR,
    ROLE_EMPLOYEE,
    ROLE_MANAGER,
    access_downgrade,
    can_edit_policy,
    can_run_audits,
    can_view_policy,
    create_session_material,
    hash_password,
    hash_session_token,
    session_expiry,
    verify_password,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api")
SESSION_COOKIE = "polis_session"
SESSION_HOURS = 8
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
ACCESS_TAGS = set(ACCESS_LEVELS)
STATUSES = {"draft", "in_review", "active", "superseded", "archived"}
DEPARTMENTS = {
    "Legal", "HR", "Engineering", "Security", "Finance", "Operations",
    "Company-Wide",
}
CATEGORIES = {
    "Security", "Privacy", "HR", "Governance", "Compliance", "Operations",
}
RELEASE_TYPES = {"major", "minor", "hotfix"}
FRAMEWORKS = {"SOC 2", "ISO 27001", "GDPR", "Internal", "Internal standard"}
_login_attempts: dict[str, list[float]] = defaultdict(list)


class LoginBody(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class UserCreateBody(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    full_name: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=14, max_length=256)
    role: str
    department: str


class AuditRunBody(BaseModel):
    scope: str = "all"
    department: Optional[str] = None
    standard: str = "SOC 2"
    policy_id: Optional[str] = None


class FindingUpdateBody(BaseModel):
    status: str


class DraftCreateBody(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    code: Optional[str] = Field(default=None, max_length=32)
    content: str = Field(default="", max_length=200_000)
    drafting_notes: str = Field(default="", max_length=4_000)
    generation_mode: str = "new"
    access_tag: str = "public"
    department: Optional[str] = None
    category: str = "Governance"
    policy_id: Optional[str] = None
    reference_version_ids: list[str] = Field(default_factory=list, max_length=20)


class DraftUpdateBody(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    code: Optional[str] = Field(default=None, max_length=32)
    content: Optional[str] = Field(default=None, max_length=200_000)
    drafting_notes: Optional[str] = Field(default=None, max_length=4_000)
    generation_mode: Optional[str] = None
    access_tag: Optional[str] = None
    department: Optional[str] = None
    category: Optional[str] = None
    policy_id: Optional[str] = None
    reference_version_ids: Optional[list[str]] = Field(default=None, max_length=20)


class DraftActionBody(BaseModel):
    action: str


class ChatBody(BaseModel):
    question: str = Field(min_length=2, max_length=2000)
    thread_id: Optional[str] = None
    department: Optional[str] = None
    policy_id: Optional[str] = None


class AccessChangeBody(BaseModel):
    requested_tag: str


class ConflictActionBody(BaseModel):
    action: str


def _session_expiry_passed(value: datetime) -> bool:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value <= utc_now()


def _set_tenant_context(db: Session, tenant_id: str) -> None:
    if db.bind and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Sign in is required.")
    session = db.get(AppSession, hash_session_token(token))
    if session is None or _session_expiry_passed(session.expires_at):
        raise HTTPException(status_code=401, detail="Session expired. Sign in again.")
    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="Account is inactive.")
    request.state.csrf_token = session.csrf_token
    request.state.session = session
    _set_tenant_context(db, user.tenant_id)
    return user


def require_csrf(request: Request, user: User = Depends(current_user)) -> User:
    supplied = request.headers.get("x-csrf-token", "")
    expected = getattr(request.state, "csrf_token", "")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=403, detail="CSRF token is missing or invalid.")
    return user


def _require_roles(user: User, *roles: str) -> None:
    if user.role not in roles:
        raise HTTPException(status_code=403, detail="This action is not permitted.")


def _audit(
    db: Session,
    user: User,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    details: Optional[dict] = None,
) -> None:
    db.add(
        AuditEvent(
            tenant_id=user.tenant_id,
            actor_id=user.id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details or {},
        )
    )


def _latest_version(db: Session, policy_id: str) -> Optional[PolicyVersion]:
    versions = db.scalars(
        select(PolicyVersion)
        .where(PolicyVersion.policy_id == policy_id)
        .order_by(desc(PolicyVersion.created_at))
    ).all()
    return next((v for v in versions if v.status == "active"), versions[0] if versions else None)


def _version_approver_ids(db: Session, version_id: str) -> set[str]:
    return set(
        db.scalars(
            select(PolicyVersionApprover.user_id).where(
                PolicyVersionApprover.version_id == version_id
            )
        ).all()
    )


def _version_readable(
    db: Session, policy: Policy, version: PolicyVersion, user: User
) -> bool:
    if version.tenant_id != user.tenant_id:
        return False
    if version.status in {"draft", "in_review"}:
        if user.role == ROLE_ADMIN or version.created_by == user.id:
            return True
        if user.role == ROLE_MANAGER and policy.department == user.department:
            return True
        if user.role == ROLE_AUDITOR and version.status == "in_review":
            return True
        if user.id in _version_approver_ids(db, version.id):
            return True
        return False
    return can_view_policy(
        policy, version, user, _version_approver_ids(db, version.id)
    )


def _metadata_only(policy: Policy, version: PolicyVersion, user: User) -> bool:
    return user.role == ROLE_AUDITOR and version.access_tag == "admin"


def _policy_payload(
    db: Session, policy: Policy, version: PolicyVersion, user: User
) -> dict:
    drift = db.scalar(
        select(DriftRecord)
        .where(DriftRecord.target_version_id == version.id)
        .order_by(desc(DriftRecord.created_at))
        .limit(1)
    )
    findings = db.scalars(
        select(AuditFinding).where(
            AuditFinding.policy_id == policy.id,
            AuditFinding.status.in_(("open", "in_progress")),
        )
    ).all()
    audit_score = max(
        0,
        100
        - sum(
            {"critical": 20, "high": 12, "medium": 6, "low": 2}.get(
                finding.severity, 0
            )
            for finding in findings
        ),
    )
    metadata_only = _metadata_only(policy, version, user)
    return {
        "id": policy.id,
        "code": policy.code,
        "title": policy.title,
        "department": policy.department,
        "category": policy.category,
        "owner_name": _user_name(db, policy.owner_id),
        "access_tag": version.access_tag,
        "allowed_departments": version.allowed_departments or [],
        "version_id": version.id,
        "version": version.version,
        "release_type": version.release_type,
        "status": version.status,
        "drift_status": drift.severity if drift else "none",
        "drift_id": drift.id if drift else None,
        "audit_score": audit_score,
        "review_date": _date_value(version.review_date),
        "effective_date": _date_value(version.effective_date),
        "metadata_only": metadata_only,
    }


def _user_name(db: Session, user_id: Optional[str]) -> str:
    if not user_id:
        return "Unassigned"
    user = db.get(User, user_id)
    return user.full_name if user else "Unassigned"


def _date_value(value) -> Optional[str]:
    return value.isoformat() if value else None


def _find_accessible_policy(
    db: Session, policy_id: str, user: User
) -> tuple[Policy, PolicyVersion]:
    policy = db.scalar(
        select(Policy).where(
            Policy.id == policy_id, Policy.tenant_id == user.tenant_id
        )
    )
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found.")
    version = _latest_version(db, policy.id)
    metadata_only_allowed = (
        version is not None
        and user.role == ROLE_AUDITOR
        and version.access_tag == "admin"
        and version.status == "active"
    )
    if version is None or (
        not _version_readable(db, policy, version, user) and not metadata_only_allowed
    ):
        raise HTTPException(status_code=404, detail="Policy not found.")
    return policy, version


def _visible_policies(db: Session, user: User) -> list[tuple[Policy, PolicyVersion]]:
    visible = []
    for policy in db.scalars(
        select(Policy)
        .where(Policy.tenant_id == user.tenant_id)
        .order_by(Policy.title)
    ).all():
        version = _latest_version(db, policy.id)
        if version and _version_readable(db, policy, version, user):
            visible.append((policy, version))
        elif (
            version
            and user.role == ROLE_AUDITOR
            and version.access_tag == "admin"
            and version.status == "active"
        ):
            visible.append((policy, version))
    return visible


def _require_edit(db: Session, policy: Policy, version: PolicyVersion, user: User):
    if not can_edit_policy(policy, version, user):
        raise HTTPException(status_code=403, detail="Policy editing is not permitted.")


def _validate_date(value: str, field: str) -> date:
    try:
        parsed = date.fromisoformat(value)
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail=f"{field} must be an ISO date.")
    return parsed


def _validate_code(code: str) -> str:
    code = code.strip().upper()
    if not re.fullmatch(r"[A-Z]{2,5}-[A-Z]{2,5}-[0-9]{3,4}", code):
        raise HTTPException(status_code=422, detail="Policy ID format is invalid.")
    return code


def _check_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    host = request.headers.get("host")
    if origin and host and urlparse(origin).netloc.lower() != host.lower():
        raise HTTPException(status_code=403, detail="Cross-origin sign-in is not allowed.")


@router.post("/auth/login")
def login(body: LoginBody, request: Request, db: Session = Depends(get_db)):
    _check_same_origin(request)
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    recent = [item for item in _login_attempts[client_ip] if now - item < 60]
    if len(recent) >= 8:
        raise HTTPException(status_code=429, detail="Too many sign-in attempts. Try again shortly.")
    recent.append(now)
    _login_attempts[client_ip] = recent

    email = body.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email, User.is_active.is_(True)))
    if user is None or not verify_password(
        body.password, user.password_hash if user else _DUMMY_PASSWORD_HASH
    ):
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    _login_attempts.pop(client_ip, None)

    token, csrf_token = create_session_material()
    expires_at = session_expiry()
    db.add(
        AppSession(
            token_hash=hash_session_token(token),
            csrf_token=csrf_token,
            user_id=user.id,
            expires_at=expires_at,
        )
    )
    db.query(AppSession).filter(AppSession.expires_at < utc_now()).delete()
    db.commit()
    secure_cookie = os.getenv("POLIS_COOKIE_SECURE", "false").lower() == "true"
    response = {
        "user": _user_payload(user),
        "csrf_token": csrf_token,
    }
    from fastapi.responses import JSONResponse

    result = JSONResponse(response)
    result.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_HOURS * 3600,
        httponly=True,
        secure=secure_cookie,
        samesite="strict",
        path="/",
    )
    return result


def _user_payload(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "department": user.department,
    }


_DUMMY_PASSWORD_HASH = "pbkdf2_sha256$600000$MDEyMzQ1Njc4OWFiY2RlZg==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


@router.get("/auth/session")
def auth_session(request: Request, user: User = Depends(current_user)):
    return {"user": _user_payload(user), "csrf_token": request.state.csrf_token}


@router.post("/auth/logout")
def logout(
    request: Request,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    session = getattr(request.state, "session", None)
    if session:
        db.delete(session)
        db.commit()
    from fastapi.responses import JSONResponse

    result = JSONResponse({"status": "signed_out"})
    result.delete_cookie(SESSION_COOKIE, path="/", samesite="strict")
    return result


@router.get("/dashboard")
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_db)):
    visible = _visible_policies(db, user)
    active = [(p, v) for p, v in visible if v.status == "active" and not _metadata_only(p, v, user)]
    visible_ids = {policy.id for policy, _ in visible}
    visible_version_ids = {version.id for _, version in visible}
    open_drift = db.scalars(
        select(DriftRecord)
        .where(
            DriftRecord.tenant_id == user.tenant_id,
            DriftRecord.target_version_id.in_(visible_version_ids or [""]),
            DriftRecord.resolution_status == "pending",
        )
        .order_by(desc(DriftRecord.created_at))
        .limit(8)
    ).all()
    review_queue = []
    today = date.today()
    for policy, version in active:
        if version.review_date and (version.review_date - today).days <= 30:
            review_queue.append(
                {
                    "policy_id": policy.id,
                    "title": policy.title,
                    "code": policy.code,
                    "department": policy.department,
                    "review_date": _date_value(version.review_date),
                    "days_until_review": (version.review_date - today).days,
                    "owner_name": _user_name(db, policy.owner_id),
                }
            )
    review_queue.sort(key=lambda item: item["review_date"] or "")

    latest_audit = db.scalar(
        select(ComplianceAudit)
        .where(
            ComplianceAudit.tenant_id == user.tenant_id,
            *(
                [ComplianceAudit.department == user.department]
                if user.role == ROLE_MANAGER
                else []
            ),
        )
        .order_by(desc(ComplianceAudit.created_at))
        .limit(1)
    )
    open_findings = db.scalars(
        select(AuditFinding).where(
            AuditFinding.tenant_id == user.tenant_id,
            AuditFinding.policy_id.in_(visible_ids or [""]),
            AuditFinding.status.in_(("open", "in_progress")),
        )
    ).all()
    by_department: dict[str, list[int]] = defaultdict(list)
    for policy, version in active:
        score = _policy_payload(db, policy, version, user)["audit_score"]
        by_department[policy.department].append(score)
    return {
        "active_policy_count": len(active),
        "open_drift_count": len(open_drift),
        "compliance_readiness": latest_audit.readiness_score if latest_audit else 0,
        "unresolved_findings": len(open_findings),
        "recent_drift": [
            {
                "id": drift.id,
                "policy": _policy_payload(
                    db,
                    db.get(Policy, drift.policy_id),
                    db.get(PolicyVersion, drift.target_version_id),
                    user,
                ),
                "severity": drift.severity,
                "summary": drift.summary,
                "added_count": drift.added_count,
                "modified_count": drift.modified_count,
                "removed_count": drift.removed_count,
                "created_at": drift.created_at.isoformat(),
            }
            for drift in open_drift
        ],
        "upcoming_reviews": review_queue[:8],
        "department_scores": [
            {
                "department": department,
                "score": round(sum(scores) / len(scores)),
                "count": len(scores),
            }
            for department, scores in sorted(by_department.items())
        ],
    }


@router.get("/policies")
def list_policies(
    search: str = "",
    access_tag: str = "",
    status: str = "",
    department: str = "",
    drift_status: str = "",
    audit_status: str = "",
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    query = search.strip().casefold()
    result = []
    for policy, version in _visible_policies(db, user):
        item = _policy_payload(db, policy, version, user)
        if query and query not in f"{policy.code} {policy.title} {policy.department}".casefold():
            if item["metadata_only"]:
                continue
            sections = db.scalars(
                select(PolicySection).where(PolicySection.version_id == version.id)
            ).all()
            if not any(query in section.content.casefold() for section in sections):
                continue
        if access_tag and version.access_tag != access_tag:
            continue
        if status and version.status != status:
            continue
        if department and policy.department != department:
            continue
        if drift_status and item["drift_status"] != drift_status:
            continue
        if audit_status == "action_required" and item["audit_score"] >= 80:
            continue
        if audit_status == "passed" and item["audit_score"] < 80:
            continue
        result.append(item)
    return {"items": result, "total": len(result)}


@router.get("/policies/{policy_id}")
def get_policy(
    policy_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    policy, version = _find_accessible_policy(db, policy_id, user)
    payload = _policy_payload(db, policy, version, user)
    if payload["metadata_only"]:
        return {"policy": payload, "sections": []}
    sections = db.scalars(
        select(PolicySection)
        .where(PolicySection.version_id == version.id)
        .order_by(PolicySection.section_id)
    ).all()
    return {
        "policy": payload,
        "sections": [
            {
                "id": section.id,
                "section_id": section.section_id,
                "heading": section.heading,
                "content": section.content,
            }
            for section in sections
        ],
    }


@router.get("/policies/{policy_id}/versions")
def list_versions(
    policy_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    policy, _ = _find_accessible_policy(db, policy_id, user)
    items = []
    for version in db.scalars(
        select(PolicyVersion)
        .where(PolicyVersion.policy_id == policy.id)
        .order_by(desc(PolicyVersion.created_at))
    ).all():
        if _version_readable(db, policy, version, user):
            items.append(
                {
                    "id": version.id,
                    "version": version.version,
                    "status": version.status,
                    "access_tag": version.access_tag,
                    "created_at": version.created_at.isoformat(),
                }
            )
    return {"items": items}


@router.get("/policy-versions/pending")
def list_pending_policy_versions(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    versions = db.scalars(
        select(PolicyVersion)
        .where(
            PolicyVersion.tenant_id == user.tenant_id,
            PolicyVersion.status.in_(("draft", "in_review")),
        )
        .order_by(desc(PolicyVersion.created_at))
    ).all()
    items = []
    for version in versions:
        policy = db.get(Policy, version.policy_id)
        if policy is None or not _version_readable(db, policy, version, user):
            continue
        approvers = db.scalars(
            select(PolicyVersionApprover).where(
                PolicyVersionApprover.version_id == version.id,
                PolicyVersionApprover.tenant_id == user.tenant_id,
            )
        ).all()
        pending_count = sum(item.approved_at is None for item in approvers)
        current_approver = next(
            (item for item in approvers if item.user_id == user.id), None
        )
        items.append(
            {
                "version_id": version.id,
                "policy_id": policy.id,
                "policy_code": policy.code,
                "policy_title": policy.title,
                "version": version.version,
                "status": version.status,
                "access_tag": version.access_tag,
                "approver_count": len(approvers),
                "pending_approvals": pending_count,
                "can_submit": version.status == "draft"
                and can_edit_policy(policy, version, user),
                "can_approve": version.status == "in_review"
                and current_approver is not None
                and current_approver.approved_at is None,
                "can_publish": user.role == ROLE_ADMIN
                and version.status == "in_review"
                and bool(approvers)
                and pending_count == 0,
            }
        )
    return {"items": items}


@router.post("/policy-versions/{version_id}/actions")
def policy_version_action(
    version_id: str,
    body: DraftActionBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    version = db.scalar(
        select(PolicyVersion).where(
            PolicyVersion.id == version_id,
            PolicyVersion.tenant_id == user.tenant_id,
        )
    )
    if version is None:
        raise HTTPException(status_code=404, detail="Policy version not found.")
    policy = db.get(Policy, version.policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy version not found.")
    if body.action == "submit":
        if not can_edit_policy(policy, version, user):
            raise HTTPException(status_code=403, detail="Submitting this version is not permitted.")
        if version.status != "draft":
            raise HTTPException(status_code=409, detail="Only draft versions can be submitted.")
        if not db.scalar(
            select(PolicyVersionApprover.id).where(
                PolicyVersionApprover.tenant_id == user.tenant_id,
                PolicyVersionApprover.version_id == version.id,
            )
        ):
            raise HTTPException(status_code=422, detail="Assign at least one approver before submitting.")
        version.status = "in_review"
        _audit(db, user, "policy_version_submitted", "policy_version", version.id)
    elif body.action == "publish":
        _require_roles(user, ROLE_ADMIN)
        if version.status != "in_review":
            raise HTTPException(status_code=409, detail="Submit the version for review before publishing.")
        approvers = db.scalars(
            select(PolicyVersionApprover).where(
                PolicyVersionApprover.tenant_id == user.tenant_id,
                PolicyVersionApprover.version_id == version.id,
            )
        ).all()
        if not approvers or any(item.approved_at is None for item in approvers):
            raise HTTPException(status_code=409, detail="All assigned approvers must approve before publishing.")
        active_versions = db.scalars(
            select(PolicyVersion).where(
                PolicyVersion.tenant_id == user.tenant_id,
                PolicyVersion.policy_id == policy.id,
                PolicyVersion.status == "active",
            )
        ).all()
        if any(
            access_downgrade(active_version.access_tag, version.access_tag)
            for active_version in active_versions
        ):
            raise HTTPException(
                status_code=409,
                detail="A lower access tag requires a separate dual-approval request before publishing.",
            )
        for active_version in active_versions:
            active_version.status = "superseded"
        version.status = "active"
        version.published_at = utc_now()
        _audit(
            db, user, "policy_version_published", "policy_version", version.id,
            {"policy_code": policy.code, "version": version.version},
        )
    else:
        raise HTTPException(status_code=422, detail="Unknown policy version action.")
    db.commit()
    return {
        "version_id": version.id,
        "status": version.status,
        "policy_code": policy.code,
        "version": version.version,
    }


@router.post("/policy-versions/{version_id}/approve")
def approve_policy_version(
    version_id: str,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    version = db.scalar(
        select(PolicyVersion).where(
            PolicyVersion.id == version_id,
            PolicyVersion.tenant_id == user.tenant_id,
            PolicyVersion.status == "in_review",
        )
    )
    if version is None:
        raise HTTPException(status_code=404, detail="Policy version awaiting review not found.")
    approver = db.scalar(
        select(PolicyVersionApprover).where(
            PolicyVersionApprover.tenant_id == user.tenant_id,
            PolicyVersionApprover.version_id == version.id,
            PolicyVersionApprover.user_id == user.id,
        )
    )
    if approver is None:
        raise HTTPException(status_code=403, detail="You are not assigned to approve this version.")
    if approver.approved_at is None:
        approver.approved_at = utc_now()
        _audit(db, user, "policy_version_approved", "policy_version", version.id)
        db.commit()
    return {"version_id": version.id, "approved": True}


@router.get("/policies/{policy_id}/compare")
def compare_versions(
    policy_id: str,
    baseline_id: str,
    target_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    policy, _ = _find_accessible_policy(db, policy_id, user)
    versions = {
        version.id: version
        for version in db.scalars(
            select(PolicyVersion).where(
                PolicyVersion.policy_id == policy.id,
                PolicyVersion.id.in_([baseline_id, target_id]),
            )
        ).all()
    }
    baseline = versions.get(baseline_id)
    target = versions.get(target_id)
    if (
        baseline is None
        or target is None
        or not _version_readable(db, policy, baseline, user)
        or not _version_readable(db, policy, target, user)
    ):
        raise HTTPException(status_code=404, detail="Version not found.")
    base_sections = {
        section.section_id: section
        for section in db.scalars(
            select(PolicySection).where(PolicySection.version_id == baseline.id)
        ).all()
    }
    target_sections = {
        section.section_id: section
        for section in db.scalars(
            select(PolicySection).where(PolicySection.version_id == target.id)
        ).all()
    }
    changes = []
    for section_id in sorted(set(base_sections) | set(target_sections)):
        before = base_sections.get(section_id)
        after = target_sections.get(section_id)
        state = "added" if before is None else "removed" if after is None else "modified" if before.content != after.content else "unchanged"
        changes.append(
            {
                "section_id": section_id,
                "state": state,
                "before": before.content if before else "",
                "after": after.content if after else "",
                "heading": (after or before).heading,
            }
        )
    added = sum(change["state"] == "added" for change in changes)
    removed = sum(change["state"] == "removed" for change in changes)
    modified = sum(change["state"] == "modified" for change in changes)
    conflicts = []
    for conflict in db.scalars(
        select(CrossPolicyConflict).where(
            CrossPolicyConflict.source_version_id == target.id,
            CrossPolicyConflict.resolution_status == "pending",
        )
    ).all():
        other_policy = db.get(
            Policy,
            db.get(PolicyVersion, conflict.conflicting_version_id).policy_id,
        )
        other_version = db.get(PolicyVersion, conflict.conflicting_version_id)
        if _version_readable(db, other_policy, other_version, user):
            conflicts.append(
                {
                    "policy_code": other_policy.code,
                    "policy_title": other_policy.title,
                    "description": conflict.description,
                }
            )
        else:
            conflicts.append(
                {"restricted": True, "message": "Conflict detected with a restricted policy (Contact Legal/Admin)."}
            )
    return {
        "policy_id": policy.id,
        "baseline": {"id": baseline.id, "version": baseline.version},
        "target": {"id": target.id, "version": target.version},
        "counts": {"added": added, "modified": modified, "removed": removed},
        "severity": "high" if modified > 2 else "medium" if modified else "low",
        "changes": changes,
        "conflicts": conflicts,
    }


@router.post("/policies", status_code=201)
def upload_policy(
    request: Request,
    file: UploadFile = File(...),
    title: str = Form(...),
    code: str = Form(...),
    department: str = Form(...),
    category: str = Form(...),
    version: str = Form(...),
    release_type: str = Form(...),
    access_tag: str = Form(...),
    effective_date: str = Form(...),
    review_date: str = Form(...),
    supersedes: str = Form(""),
    allowed_departments: str = Form(""),
    owner_email: str = Form(""),
    regulatory_frameworks: str = Form(""),
    approver_emails: str = Form(""),
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if user.role not in {ROLE_ADMIN, ROLE_MANAGER}:
        raise HTTPException(status_code=403, detail="Policy upload is not permitted.")
    safe_code = _validate_code(code)
    if not 3 <= len(title.strip()) <= 200:
        raise HTTPException(status_code=422, detail="Policy title must be 3–200 characters.")
    if access_tag not in ACCESS_TAGS or release_type not in {"major", "minor", "hotfix"}:
        raise HTTPException(status_code=422, detail="Access tag or release type is invalid.")
    if department not in DEPARTMENTS or category not in CATEGORIES:
        raise HTTPException(status_code=422, detail="Department or category is invalid.")
    if user.role == ROLE_MANAGER and department != user.department:
        raise HTTPException(status_code=403, detail="Managers may upload only for their department.")
    if access_tag == "admin" and user.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only Governance Admins may assign the Admin tag.")
    owner = user
    if owner_email.strip():
        candidate_owner = db.scalar(
            select(User).where(
                User.tenant_id == user.tenant_id,
                User.email == owner_email.strip().lower(),
                User.is_active.is_(True),
            )
        )
        if candidate_owner is None:
            raise HTTPException(status_code=422, detail="Owner must be an active workspace user.")
        if user.role != ROLE_ADMIN and candidate_owner.id != user.id:
            raise HTTPException(status_code=403, detail="Only Governance Admins may assign another owner.")
        owner = candidate_owner
    if not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}(?:-[a-zA-Z0-9.-]+)?", version.strip()):
        raise HTTPException(status_code=422, detail="Version must use a value such as 1.0.0.")

    original_name = Path((file.filename or "").replace("\\", "/")).name
    extension = Path(original_name).suffix.lower()
    if extension not in {".pdf", ".docx", ".txt"}:
        raise HTTPException(status_code=415, detail="Only PDF, DOCX, and TXT files are supported.")
    content = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 25 MB upload limit.")
    if extension == ".pdf" and not content.startswith(b"%PDF-"):
        raise HTTPException(status_code=415, detail="File content does not match a PDF document.")
    if extension == ".docx" and not content.startswith(b"PK"):
        raise HTTPException(status_code=415, detail="File content does not match a DOCX document.")
    try:
        extracted = DocumentLoader.load(content, original_name)
    except ValueError:
        raise HTTPException(status_code=422, detail="Could not read the uploaded document.")
    if not extracted.strip():
        raise HTTPException(status_code=422, detail="The uploaded document contains no readable text.")

    existing = db.scalar(
        select(Policy).where(
            Policy.tenant_id == user.tenant_id, Policy.code == safe_code
        )
    )
    if existing is None:
        policy = Policy(
            tenant_id=user.tenant_id,
            code=safe_code,
            title=title.strip(),
            department=department,
            category=category,
            owner_id=owner.id,
        )
        db.add(policy)
        db.flush()
    else:
        policy = existing
        if user.role == ROLE_ADMIN and owner_email.strip():
            policy.owner_id = owner.id
        previous = _latest_version(db, policy.id)
        if previous is None:
            raise HTTPException(status_code=409, detail="Existing policy has no version.")
        _require_edit(db, policy, previous, user)

    supersedes_version = None
    if supersedes:
        candidate = db.scalar(
            select(Policy).where(
                Policy.tenant_id == user.tenant_id,
                (Policy.id == supersedes) | (Policy.code == supersedes.upper()),
            )
        )
        if candidate is None:
            raise HTTPException(status_code=404, detail="The selected predecessor was not found.")
        candidate_version = _latest_version(db, candidate.id)
        if candidate_version is None or not _version_readable(db, candidate, candidate_version, user):
            raise HTTPException(status_code=404, detail="The selected predecessor was not found.")
        supersedes_version = candidate_version.id

    allow_departments = sorted(
        {item.strip() for item in allowed_departments.split(",") if item.strip()}
    )
    if any(item not in DEPARTMENTS for item in allow_departments):
        raise HTTPException(status_code=422, detail="An allowed department is invalid.")
    if access_tag == "private" and not allow_departments:
        allow_departments = [department]
    frameworks = sorted(
        {item.strip() for item in regulatory_frameworks.split(",") if item.strip()}
    )
    if any(item not in FRAMEWORKS for item in frameworks):
        raise HTTPException(status_code=422, detail="A regulatory framework is invalid.")

    storage_key = f"{user.tenant_id}/{new_id()}{extension}"
    upload_dir = Path(os.getenv("POLIS_UPLOAD_DIR", Path(__file__).resolve().parents[1] / "data" / "uploads")).resolve()
    stored_path = (upload_dir / storage_key).resolve()
    if upload_dir not in stored_path.parents:
        raise HTTPException(status_code=400, detail="Invalid upload path.")
    stored_path.parent.mkdir(parents=True, exist_ok=True)
    version_record = PolicyVersion(
        tenant_id=user.tenant_id,
        policy_id=policy.id,
        version=version.strip(),
        release_type=release_type,
        status="draft",
        access_tag=access_tag,
        allowed_departments=allow_departments,
        explicit_user_ids=[],
        allow_ai_qa_citation=True,
        supersedes_version_id=supersedes_version,
        source_filename=original_name[:255],
        storage_key=storage_key,
        mime_type=file.content_type or "application/octet-stream",
        sha256_hash=hashlib.sha256(content).hexdigest(),
        effective_date=_validate_date(effective_date, "Effective date"),
        review_date=_validate_date(review_date, "Review date"),
        regulatory_frameworks=frameworks,
        created_by=user.id,
    )
    db.add(version_record)
    db.flush()
    split_docs = LegalClauseSplitter().create_documents(
        [extracted], metadatas=[{"source": original_name}]
    )
    for document in split_docs:
        section_id = str(document.metadata.get("clause_id", "Intro"))[:64]
        db.add(
            PolicySection(
                tenant_id=user.tenant_id,
                version_id=version_record.id,
                section_id=section_id,
                heading=section_id,
                content=document.page_content,
            )
        )
    approver_list = sorted(
        {item.strip().lower() for item in approver_emails.split(",") if item.strip()}
    )
    if not approver_list:
        raise HTTPException(status_code=422, detail="Assign at least one approver before uploading.")
    for email in approver_list:
        approver = db.scalar(
            select(User).where(
                User.tenant_id == user.tenant_id,
                User.email == email,
                User.is_active.is_(True),
            )
        )
        if approver is None:
            raise HTTPException(status_code=422, detail=f"Approver {email} is not an active workspace user.")
        db.add(
            PolicyVersionApprover(
                tenant_id=user.tenant_id,
                version_id=version_record.id,
                user_id=approver.id,
            )
        )

    stored_path.write_bytes(content)
    if supersedes_version:
        baseline_sections = db.scalars(
            select(PolicySection).where(PolicySection.version_id == supersedes_version)
        ).all()
        baseline_by_id = {section.section_id: section.content for section in baseline_sections}
        target_by_id = {document.metadata.get("clause_id", "Intro"): document.page_content for document in split_docs}
        added = len(set(target_by_id) - set(baseline_by_id))
        removed = len(set(baseline_by_id) - set(target_by_id))
        modified = sum(
            baseline_by_id[key] != target_by_id[key]
            for key in set(baseline_by_id) & set(target_by_id)
        )
        db.add(
            DriftRecord(
                tenant_id=user.tenant_id,
                policy_id=policy.id,
                baseline_version_id=supersedes_version,
                target_version_id=version_record.id,
                severity="high" if modified > 2 else "medium" if modified else "low",
                added_count=added,
                modified_count=modified,
                removed_count=removed,
                summary=f"Version comparison found {added} added, {modified} modified, and {removed} removed sections.",
            )
        )
    _audit(
        db, user, "policy_version_uploaded", "policy_version", version_record.id,
        {"policy_code": policy.code, "access_tag": access_tag, "sha256": version_record.sha256_hash},
    )
    try:
        db.flush()
        policy_payload = _policy_payload(db, policy, version_record, user)
        db.commit()
    except IntegrityError:
        db.rollback()
        stored_path.unlink(missing_ok=True)
        raise HTTPException(status_code=409, detail="Policy ID and version must be unique.")
    except SQLAlchemyError:
        db.rollback()
        stored_path.unlink(missing_ok=True)
        logger.exception("Policy version persistence failed.")
        raise HTTPException(status_code=500, detail="Policy upload could not be saved.")
    return {
        "status": "created",
        "policy": policy_payload,
        "section_count": len(split_docs),
    }


@router.get("/files/{version_id}")
def download_source_file(
    version_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    version = db.scalar(
        select(PolicyVersion).where(
            PolicyVersion.id == version_id,
            PolicyVersion.tenant_id == user.tenant_id,
        )
    )
    if version is None or not version.storage_key:
        raise HTTPException(status_code=404, detail="Source file not found.")
    policy = db.get(Policy, version.policy_id)
    if not _version_readable(db, policy, version, user) or _metadata_only(policy, version, user):
        raise HTTPException(status_code=404, detail="Source file not found.")
    upload_dir = Path(os.getenv("POLIS_UPLOAD_DIR", Path(__file__).resolve().parents[1] / "data" / "uploads")).resolve()
    path = (upload_dir / version.storage_key).resolve()
    if upload_dir not in path.parents or not path.is_file():
        raise HTTPException(status_code=404, detail="Source file not found.")
    return FileResponse(path, filename=version.source_filename, media_type="application/octet-stream")


@router.get("/drift")
def list_drift(user: User = Depends(current_user), db: Session = Depends(get_db)):
    visible_versions = {
        version.id
        for policy, version in _visible_policies(db, user)
        if not _metadata_only(policy, version, user)
    }
    items = []
    records = db.scalars(
        select(DriftRecord)
        .where(
            DriftRecord.tenant_id == user.tenant_id,
            DriftRecord.target_version_id.in_(visible_versions or [""]),
        )
        .order_by(desc(DriftRecord.created_at))
    ).all()
    for record in records:
        policy = db.get(Policy, record.policy_id)
        version = db.get(PolicyVersion, record.target_version_id)
        if policy is None or version is None or not _version_readable(db, policy, version, user):
            continue
        items.append(
            {
                "id": record.id,
                "policy": _policy_payload(db, policy, version, user),
                "baseline_version_id": record.baseline_version_id,
                "target_version_id": record.target_version_id,
                "severity": record.severity,
                "added_count": record.added_count,
                "modified_count": record.modified_count,
                "removed_count": record.removed_count,
                "summary": record.summary,
                "resolution_status": record.resolution_status,
            }
        )
    return {"items": items}


@router.post("/drift/{drift_id}/resolve")
def resolve_drift(
    drift_id: str,
    body: ConflictActionBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if body.action not in {"accepted", "flagged", "reverted"}:
        raise HTTPException(status_code=422, detail="Resolution action is invalid.")
    record = db.scalar(
        select(DriftRecord).where(
            DriftRecord.id == drift_id, DriftRecord.tenant_id == user.tenant_id
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Drift record not found.")
    policy = db.get(Policy, record.policy_id)
    version = db.get(PolicyVersion, record.target_version_id)
    if not _version_readable(db, policy, version, user):
        raise HTTPException(status_code=404, detail="Drift record not found.")
    if user.role not in {ROLE_ADMIN, ROLE_AUDITOR} and not can_edit_policy(policy, version, user):
        raise HTTPException(status_code=403, detail="Drift review is not permitted.")
    record.resolution_status = body.action
    _audit(db, user, f"drift_{body.action}", "drift_record", record.id)
    db.commit()
    return {"id": record.id, "resolution_status": record.resolution_status}


@router.post("/conflicts/{conflict_id}/resolve")
def resolve_conflict(
    conflict_id: str,
    body: ConflictActionBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if body.action not in {"accepted", "flagged", "reverted"}:
        raise HTTPException(status_code=422, detail="Resolution action is invalid.")
    conflict = db.scalar(
        select(CrossPolicyConflict).where(
            CrossPolicyConflict.id == conflict_id,
            CrossPolicyConflict.tenant_id == user.tenant_id,
        )
    )
    if conflict is None:
        raise HTTPException(status_code=404, detail="Conflict not found.")
    source_version = db.get(PolicyVersion, conflict.source_version_id)
    source_policy = db.get(Policy, source_version.policy_id)
    other_version = db.get(PolicyVersion, conflict.conflicting_version_id)
    other_policy = db.get(Policy, other_version.policy_id)
    if (
        not _version_readable(db, source_policy, source_version, user)
        or not _version_readable(db, other_policy, other_version, user)
    ):
        raise HTTPException(status_code=404, detail="Conflict not found.")
    if user.role not in {ROLE_ADMIN, ROLE_AUDITOR} and not can_edit_policy(
        source_policy, source_version, user
    ):
        raise HTTPException(status_code=403, detail="Conflict review is not permitted.")
    conflict.resolution_status = body.action
    _audit(db, user, f"policy_conflict_{body.action}", "cross_policy_conflict", conflict.id)
    db.commit()
    return {"id": conflict.id, "resolution_status": conflict.resolution_status}


@router.post("/policies/{policy_id}/access-change", status_code=201)
def request_access_change(
    policy_id: str,
    body: AccessChangeBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if body.requested_tag not in ACCESS_TAGS:
        raise HTTPException(status_code=422, detail="Access tag is invalid.")
    policy, version = _find_accessible_policy(db, policy_id, user)
    if user.role != ROLE_ADMIN:
        _require_edit(db, policy, version, user)
    if body.requested_tag == version.access_tag:
        raise HTTPException(status_code=409, detail="Policy already has that access tag.")
    request_row = AccessChangeRequest(
        tenant_id=user.tenant_id,
        policy_id=policy.id,
        version_id=version.id,
        requested_tag=body.requested_tag,
        requested_by=user.id,
    )
    if not access_downgrade(version.access_tag, body.requested_tag) and user.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only Governance Admins may increase access restrictions.")
    if not access_downgrade(version.access_tag, body.requested_tag):
        version.access_tag = body.requested_tag
        request_row.status = "approved"
        request_row.resolved_at = utc_now()
        db.add(request_row)
        db.flush()
        _audit(
            db, user, "access_tag_changed", "policy", policy.id,
            {"new_tag": version.access_tag, "request_id": request_row.id},
        )
        db.commit()
        return {
            "id": request_row.id,
            "status": request_row.status,
            "dual_approval_required": False,
        }
    db.add(request_row)
    db.flush()
    _audit(
        db, user, "access_change_requested", "policy", policy.id,
        {"from": version.access_tag, "to": body.requested_tag, "request_id": request_row.id},
    )
    db.commit()
    return {"id": request_row.id, "status": "pending", "dual_approval_required": access_downgrade(version.access_tag, body.requested_tag)}


@router.get("/access-requests")
def list_access_requests(user: User = Depends(current_user), db: Session = Depends(get_db)):
    query = select(AccessChangeRequest).where(
        AccessChangeRequest.tenant_id == user.tenant_id,
        AccessChangeRequest.status == "pending",
    )
    if user.role != ROLE_ADMIN:
        query = query.where(AccessChangeRequest.requested_by == user.id)
    rows = db.scalars(query.order_by(desc(AccessChangeRequest.created_at))).all()
    return {
        "items": [
            {
                "id": row.id,
                "policy_code": db.get(Policy, row.policy_id).code,
                "requested_tag": row.requested_tag,
                "requested_by": _user_name(db, row.requested_by),
                "owner_approved": row.owner_approved_by is not None,
                "admin_approved": row.admin_approved_by is not None,
                "can_approve_owner": db.get(Policy, row.policy_id).owner_id == user.id
                and row.admin_approved_by != user.id,
                "can_approve_admin": user.role == ROLE_ADMIN and row.owner_approved_by != user.id,
            }
            for row in rows
        ]
    }


@router.post("/access-requests/{request_id}/approve")
def approve_access_request(
    request_id: str,
    approval_type: str = Form(...),
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    request_row = db.scalar(
        select(AccessChangeRequest).where(
            AccessChangeRequest.id == request_id,
            AccessChangeRequest.tenant_id == user.tenant_id,
            AccessChangeRequest.status == "pending",
        )
    )
    if request_row is None:
        raise HTTPException(status_code=404, detail="Access request not found.")
    policy = db.get(Policy, request_row.policy_id)
    version = db.get(PolicyVersion, request_row.version_id)
    if approval_type == "owner":
        if policy.owner_id != user.id:
            raise HTTPException(status_code=403, detail="Only the policy owner may provide owner approval.")
        if request_row.admin_approved_by == user.id:
            raise HTTPException(status_code=403, detail="Approvals must come from two different users.")
        request_row.owner_approved_by = user.id
    elif approval_type == "admin":
        _require_roles(user, ROLE_ADMIN)
        if request_row.owner_approved_by == user.id:
            raise HTTPException(status_code=403, detail="Approvals must come from two different users.")
        request_row.admin_approved_by = user.id
    else:
        raise HTTPException(status_code=422, detail="Approval type must be owner or admin.")
    if request_row.owner_approved_by and request_row.admin_approved_by:
        version.access_tag = request_row.requested_tag
        request_row.status = "approved"
        request_row.resolved_at = utc_now()
        _audit(
            db, user, "access_tag_changed", "policy", policy.id,
            {"new_tag": version.access_tag, "request_id": request_row.id},
        )
    db.commit()
    return {
        "id": request_row.id,
        "status": request_row.status,
        "owner_approved": request_row.owner_approved_by is not None,
        "admin_approved": request_row.admin_approved_by is not None,
    }


@router.get("/audits")
def list_audits(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role == ROLE_EMPLOYEE:
        raise HTTPException(status_code=403, detail="Audit results are not available to this role.")
    audit_query = select(ComplianceAudit).where(ComplianceAudit.tenant_id == user.tenant_id)
    if user.role == ROLE_MANAGER:
        audit_query = audit_query.where(ComplianceAudit.department == user.department)
    elif user.role != ROLE_ADMIN and user.role != ROLE_AUDITOR:
        raise HTTPException(status_code=403, detail="Audit results are not available to this role.")
    audits = db.scalars(
        audit_query
        .order_by(desc(ComplianceAudit.created_at))
        .limit(20)
    ).all()
    visible_policy_ids = {
        policy.id
        for policy, version in _visible_policies(db, user)
        if not _metadata_only(policy, version, user)
    }
    findings = db.scalars(
        select(AuditFinding)
        .where(
            AuditFinding.tenant_id == user.tenant_id,
            AuditFinding.policy_id.in_(visible_policy_ids or [""]),
        )
        .order_by(desc(AuditFinding.created_at))
        .limit(100)
    ).all()
    return {
        "audits": [
            {
                "id": audit.id,
                "scope": audit.scope,
                "department": audit.department,
                "standard": audit.standard,
                "status": audit.status,
                "readiness_score": audit.readiness_score,
                "pass_count": audit.pass_count,
                "warning_count": audit.warning_count,
                "fail_count": audit.fail_count,
                "created_at": audit.created_at.isoformat(),
            }
            for audit in audits
        ],
        "findings": [
            {
                "id": finding.id,
                "policy_id": finding.policy_id,
                "policy_code": db.get(Policy, finding.policy_id).code,
                "policy_title": db.get(Policy, finding.policy_id).title,
                "version_id": finding.version_id,
                "clause_number": finding.clause_number,
                "severity": finding.severity,
                "framework": finding.framework,
                "description": finding.description,
                "quoted_clause": finding.quoted_clause,
                "recommended_remediation": finding.recommended_remediation,
                "assignee": _user_name(db, finding.assignee_id),
                "due_date": _date_value(finding.due_date),
                "status": finding.status,
            }
            for finding in findings
        ],
    }


@router.post("/audits", status_code=201)
def run_audit(
    body: AuditRunBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if not can_run_audits(user):
        raise HTTPException(status_code=403, detail="Audit execution is not permitted.")
    if body.scope not in {"single", "department", "all"} or body.standard not in FRAMEWORKS:
        raise HTTPException(status_code=422, detail="Audit scope or standard is invalid.")
    visible = _visible_policies(db, user)
    candidates = [
        (policy, version)
        for policy, version in visible
        if version.status == "active"
        and not _metadata_only(policy, version, user)
        and (user.role != ROLE_MANAGER or policy.department == user.department)
        and (body.scope != "department" or policy.department == body.department)
    ]
    if body.scope == "department" and not body.department:
        raise HTTPException(status_code=422, detail="Department is required for a department audit.")
    if body.scope == "single":
        if not body.policy_id:
            raise HTTPException(status_code=422, detail="Policy is required for a single-policy audit.")
        candidates = [
            item for item in candidates if item[0].id == body.policy_id
        ]
    if not candidates:
        raise HTTPException(status_code=422, detail="No eligible active policies are in your access scope.")

    audit_scope = body.scope
    audit_department = body.department if body.scope == "department" else None
    if user.role == ROLE_MANAGER:
        if body.scope == "single":
            audit_scope = "single"
            audit_department = user.department
        else:
            audit_scope = "department"
            audit_department = user.department
    audit = ComplianceAudit(
        tenant_id=user.tenant_id,
        scope=audit_scope,
        department=audit_department,
        standard=body.standard,
        status="completed",
        created_by=user.id,
    )
    db.add(audit)
    db.flush()
    passed = warnings = failed = 0
    for policy, version in candidates:
        sections = db.scalars(
            select(PolicySection).where(PolicySection.version_id == version.id)
        ).all()
        if version.review_date and version.review_date < date.today():
            severity = "high"
            description = "Policy review date has passed."
            remediation = "Review and publish an updated version or record an approved exception."
            failed += 1
        elif not version.regulatory_frameworks:
            severity = "medium"
            description = "No regulatory framework is linked to this policy."
            remediation = "Confirm applicable frameworks with Compliance and update policy metadata."
            warnings += 1
        elif not sections:
            severity = "high"
            description = "No readable policy sections were indexed for review."
            remediation = "Re-upload a readable source document and verify clause extraction."
            failed += 1
        else:
            passed += 1
            continue
        db.add(
            AuditFinding(
                tenant_id=user.tenant_id,
                audit_id=audit.id,
                policy_id=policy.id,
                version_id=version.id,
                severity=severity,
                framework=body.standard,
                description=description,
                quoted_clause=(sections[0].content[:500] if sections else ""),
                recommended_remediation=remediation,
                assignee_id=policy.owner_id,
                due_date=date.today() + timedelta(days=30),
                status="open",
            )
        )
    total = max(1, len(candidates))
    audit.pass_count = passed
    audit.warning_count = warnings
    audit.fail_count = failed
    audit.readiness_score = round(passed * 100 / total)
    _audit(
        db, user, "compliance_audit_run", "compliance_audit", audit.id,
        {"scope": audit.scope, "standard": audit.standard, "policies_checked": total},
    )
    db.commit()
    return {
        "id": audit.id,
        "status": audit.status,
        "readiness_score": audit.readiness_score,
        "pass_count": passed,
        "warning_count": warnings,
        "fail_count": failed,
        "policies_checked": len(candidates),
        "notice": "Prototype checks cover review dates, metadata, and section extraction; this is not a certified compliance audit.",
    }


@router.patch("/findings/{finding_id}")
def update_finding(
    finding_id: str,
    body: FindingUpdateBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if body.status not in {"open", "in_progress", "resolved", "waived"}:
        raise HTTPException(status_code=422, detail="Finding status is invalid.")
    finding = db.scalar(
        select(AuditFinding).where(
            AuditFinding.id == finding_id,
            AuditFinding.tenant_id == user.tenant_id,
        )
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    policy, version = _find_accessible_policy(db, finding.policy_id, user)
    if user.role == ROLE_EMPLOYEE or (
        user.role == ROLE_MANAGER and policy.department != user.department
    ):
        raise HTTPException(status_code=403, detail="Finding update is not permitted.")
    finding.status = body.status
    _audit(db, user, "audit_finding_updated", "audit_finding", finding.id, {"status": body.status})
    db.commit()
    return {"id": finding.id, "status": finding.status}


@router.get("/drafts")
def list_drafts(user: User = Depends(current_user), db: Session = Depends(get_db)):
    query = select(Draft).where(Draft.tenant_id == user.tenant_id)
    if user.role != ROLE_ADMIN:
        query = query.where(Draft.owner_id == user.id)
    drafts = db.scalars(query.order_by(desc(Draft.updated_at)).limit(50)).all()
    return {"items": [_draft_payload(draft) for draft in drafts]}


def _draft_payload(draft: Draft) -> dict:
    return {
        "id": draft.id,
        "policy_id": draft.policy_id,
        "title": draft.title,
        "code": draft.code,
        "content": draft.content,
        "drafting_notes": draft.drafting_notes,
        "generation_mode": draft.generation_mode,
        "access_tag": draft.access_tag,
        "department": draft.department,
        "category": draft.category,
        "status": draft.status,
        "updated_at": draft.updated_at.isoformat(),
    }


@router.post("/drafts", status_code=201)
def create_draft(
    body: DraftCreateBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if user.role not in {ROLE_ADMIN, ROLE_MANAGER, ROLE_AUDITOR}:
        raise HTTPException(status_code=403, detail="Draft creation is not permitted.")
    if body.access_tag not in ACCESS_TAGS or body.category not in CATEGORIES:
        raise HTTPException(status_code=422, detail="Draft access tag or category is invalid.")
    if body.generation_mode not in {"new", "update", "audit_fix"}:
        raise HTTPException(status_code=422, detail="Draft generation mode is invalid.")
    department = body.department or user.department
    if department not in DEPARTMENTS or (user.role == ROLE_MANAGER and department != user.department):
        raise HTTPException(status_code=403, detail="Draft department is not permitted.")
    policy = None
    if body.policy_id:
        policy, version = _find_accessible_policy(db, body.policy_id, user)
        if not can_edit_policy(policy, version, user) and user.role != ROLE_AUDITOR:
            raise HTTPException(status_code=403, detail="Policy draft is not permitted.")
        department = policy.department
    reference_ids = []
    for version_id in body.reference_version_ids:
        version = db.scalar(
            select(PolicyVersion).where(
                PolicyVersion.id == version_id,
                PolicyVersion.tenant_id == user.tenant_id,
            )
        )
        if version is None:
            raise HTTPException(status_code=404, detail="Reference policy not found.")
        ref_policy = db.get(Policy, version.policy_id)
        if not _version_readable(db, ref_policy, version, user) or _metadata_only(ref_policy, version, user):
            raise HTTPException(status_code=404, detail="Reference policy not found.")
        reference_ids.append(version.id)
    draft = Draft(
        tenant_id=user.tenant_id,
        policy_id=policy.id if policy else None,
        title=body.title.strip(),
        code=_validate_code(body.code) if body.code else None,
        content=body.content,
        drafting_notes=body.drafting_notes,
        generation_mode=body.generation_mode,
        access_tag=body.access_tag,
        department=department,
        category=body.category,
        owner_id=user.id,
        reference_version_ids=reference_ids,
    )
    db.add(draft)
    db.flush()
    _audit(db, user, "draft_created", "draft", draft.id)
    db.commit()
    return _draft_payload(draft)


@router.patch("/drafts/{draft_id}")
def update_draft(
    draft_id: str,
    body: DraftUpdateBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    draft = db.scalar(
        select(Draft).where(Draft.id == draft_id, Draft.tenant_id == user.tenant_id)
    )
    if draft is None or (draft.owner_id != user.id and user.role != ROLE_ADMIN):
        raise HTTPException(status_code=404, detail="Draft not found.")
    if draft.status not in {"draft", "in_review"}:
        raise HTTPException(status_code=409, detail="Published drafts cannot be edited.")
    if body.title is not None:
        draft.title = body.title.strip()
    if "code" in body.model_fields_set:
        draft.code = _validate_code(body.code) if body.code else None
    if body.content is not None:
        draft.content = body.content
    if body.drafting_notes is not None:
        draft.drafting_notes = body.drafting_notes
    if body.generation_mode is not None:
        if body.generation_mode not in {"new", "update", "audit_fix"}:
            raise HTTPException(status_code=422, detail="Draft generation mode is invalid.")
        draft.generation_mode = body.generation_mode
    if body.department is not None:
        if body.department not in DEPARTMENTS or (
            user.role == ROLE_MANAGER and body.department != user.department
        ):
            raise HTTPException(status_code=403, detail="Draft department is not permitted.")
        draft.department = body.department
    if body.category is not None:
        if body.category not in CATEGORIES:
            raise HTTPException(status_code=422, detail="Draft category is invalid.")
        draft.category = body.category
    if "policy_id" in body.model_fields_set:
        if body.policy_id:
            policy, version = _find_accessible_policy(db, body.policy_id, user)
            if not can_edit_policy(policy, version, user) and user.role != ROLE_AUDITOR:
                raise HTTPException(status_code=403, detail="Policy draft is not permitted.")
            draft.policy_id = policy.id
            draft.department = policy.department
        else:
            draft.policy_id = None
    if body.reference_version_ids is not None:
        reference_ids = []
        for version_id in body.reference_version_ids:
            version = db.scalar(
                select(PolicyVersion).where(
                    PolicyVersion.id == version_id,
                    PolicyVersion.tenant_id == user.tenant_id,
                )
            )
            if version is None:
                raise HTTPException(status_code=404, detail="Reference policy not found.")
            ref_policy = db.get(Policy, version.policy_id)
            if not _version_readable(db, ref_policy, version, user) or _metadata_only(
                ref_policy, version, user
            ):
                raise HTTPException(status_code=404, detail="Reference policy not found.")
            reference_ids.append(version.id)
        draft.reference_version_ids = reference_ids
    if body.access_tag is not None:
        if body.access_tag not in ACCESS_TAGS:
            raise HTTPException(status_code=422, detail="Access tag is invalid.")
        if body.access_tag == "admin" and user.role != ROLE_ADMIN:
            raise HTTPException(status_code=403, detail="Only Governance Admins may assign Admin access.")
        draft.access_tag = body.access_tag
    db.commit()
    return _draft_payload(draft)


@router.post("/drafts/{draft_id}/actions")
def draft_action(
    draft_id: str,
    body: DraftActionBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    draft = db.scalar(
        select(Draft).where(Draft.id == draft_id, Draft.tenant_id == user.tenant_id)
    )
    if draft is None:
        raise HTTPException(status_code=404, detail="Draft not found.")
    if draft.owner_id != user.id and user.role != ROLE_ADMIN:
        raise HTTPException(status_code=404, detail="Draft not found.")
    if body.action == "save":
        if draft.status != "draft":
            raise HTTPException(status_code=409, detail="Only drafts can be saved.")
        draft.status = "draft"
    elif body.action == "submit":
        if draft.status != "draft":
            raise HTTPException(status_code=409, detail="Only drafts can be submitted.")
        draft.status = "in_review"
    elif body.action == "publish":
        _require_roles(user, ROLE_ADMIN)
        if draft.status != "in_review":
            raise HTTPException(status_code=409, detail="Submit the draft for review before publishing.")
        if not draft.content.strip():
            raise HTTPException(status_code=422, detail="Draft content cannot be empty.")
        policy = db.get(Policy, draft.policy_id) if draft.policy_id else None
        if policy is None:
            if not draft.code:
                raise HTTPException(status_code=422, detail="A policy ID is required to publish a new policy.")
            if db.scalar(
                select(Policy.id).where(
                    Policy.tenant_id == user.tenant_id, Policy.code == draft.code
                )
            ):
                raise HTTPException(status_code=409, detail="Policy ID is already in use.")
            policy = Policy(
                tenant_id=user.tenant_id,
                code=draft.code,
                title=draft.title,
                department=draft.department,
                category=draft.category,
                owner_id=draft.owner_id,
            )
            db.add(policy)
            db.flush()
            draft.policy_id = policy.id
            version_number = "1.0.0"
        else:
            current = _latest_version(db, policy.id)
            if current and access_downgrade(current.access_tag, draft.access_tag):
                raise HTTPException(
                    status_code=409,
                    detail="A lower access tag requires a separate dual-approval request.",
                )
            if current:
                current.status = "superseded"
                try:
                    major, minor, patch = (int(part) for part in current.version.split(".")[:3])
                    version_number = f"{major}.{minor}.{patch + 1}"
                except (ValueError, TypeError):
                    version_number = f"{current.version}-next"
            else:
                version_number = "1.0.0"
        version = PolicyVersion(
            tenant_id=user.tenant_id,
            policy_id=policy.id,
            version=version_number,
            release_type="minor",
            status="active",
            access_tag=draft.access_tag,
            allowed_departments=[draft.department] if draft.access_tag == "private" else [],
            explicit_user_ids=[],
            regulatory_frameworks=[],
            created_by=user.id,
            published_at=utc_now(),
            review_date=date.today() + timedelta(days=365),
        )
        db.add(version)
        db.flush()
        split_docs = LegalClauseSplitter().create_documents([draft.content])
        for section in split_docs:
            section_id = str(section.metadata.get("clause_id", "Intro"))[:64]
            db.add(
                PolicySection(
                    tenant_id=user.tenant_id,
                    version_id=version.id,
                    section_id=section_id,
                    heading=section_id,
                    content=section.page_content,
                )
            )
        draft.status = "published"
        _audit(db, user, "draft_published", "policy_version", version.id, {"policy_code": policy.code})
    else:
        raise HTTPException(status_code=422, detail="Unknown draft action.")
    _audit(db, user, f"draft_{body.action}", "draft", draft.id)
    db.commit()
    return _draft_payload(draft)


@router.get("/qa/threads")
def list_qa_threads(user: User = Depends(current_user), db: Session = Depends(get_db)):
    topics = db.scalars(
        select(QATopic)
        .where(QATopic.tenant_id == user.tenant_id, QATopic.user_id == user.id)
        .order_by(desc(QATopic.created_at))
        .limit(50)
    ).all()
    return {"items": [{"id": topic.id, "title": topic.title, "created_at": topic.created_at.isoformat()} for topic in topics]}


@router.get("/qa/threads/{thread_id}")
def get_qa_thread(
    thread_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    topic = db.scalar(
        select(QATopic).where(
            QATopic.id == thread_id,
            QATopic.tenant_id == user.tenant_id,
            QATopic.user_id == user.id,
        )
    )
    if topic is None:
        raise HTTPException(status_code=404, detail="Question thread not found.")
    messages = db.scalars(
        select(QAMessage)
        .where(QAMessage.topic_id == topic.id, QAMessage.tenant_id == user.tenant_id)
        .order_by(QAMessage.created_at)
    ).all()
    return {
        "id": topic.id,
        "title": topic.title,
        "messages": [
            {
                "id": message.id,
                "role": message.role,
                "content": message.content,
                "citations": message.citations,
                "created_at": message.created_at.isoformat(),
            }
            for message in messages
        ],
    }


@router.post("/qa/ask", status_code=201)
def ask_policy_question(
    body: ChatBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if user.role == ROLE_EMPLOYEE and body.department and body.department != user.department:
        raise HTTPException(status_code=403, detail="Department filter is outside your access scope.")
    topic = None
    if body.thread_id:
        topic = db.scalar(
            select(QATopic).where(
                QATopic.id == body.thread_id,
                QATopic.tenant_id == user.tenant_id,
                QATopic.user_id == user.id,
            )
        )
        if topic is None:
            raise HTTPException(status_code=404, detail="Question thread not found.")
    else:
        topic = QATopic(
            tenant_id=user.tenant_id,
            user_id=user.id,
            title=body.question[:180],
        )
        db.add(topic)
        db.flush()
    db.add(
        QAMessage(
            tenant_id=user.tenant_id,
            topic_id=topic.id,
            role="user",
            content=body.question.strip(),
            citations=[],
        )
    )

    terms = {
        term
        for term in re.findall(r"[a-zA-Z0-9]{3,}", body.question.casefold())
        if term not in {"the", "and", "for", "with", "what", "when", "where", "does", "can", "our", "are"}
    }
    matches = []
    for policy, version in _visible_policies(db, user):
        if (
            version.status != "active"
            or not version.allow_ai_qa_citation
            or _metadata_only(policy, version, user)
            or (body.department and policy.department != body.department)
            or (body.policy_id and policy.id != body.policy_id)
        ):
            continue
        sections = db.scalars(
            select(PolicySection).where(
                PolicySection.tenant_id == user.tenant_id,
                PolicySection.version_id == version.id,
            )
        ).all()
        for section in sections:
            text = section.content.casefold()
            score = sum(text.count(term) for term in terms)
            if score:
                matches.append((score, policy, version, section))
    matches.sort(key=lambda row: row[0], reverse=True)

    citations = []
    for _, policy, version, section in matches[:3]:
        citations.append(
            {
                "policy_id": policy.id,
                "policy_code": policy.code,
                "policy_title": policy.title,
                "version": version.version,
                "version_id": version.id,
                "access_tag": version.access_tag,
                "section_id": section.section_id,
                "content": section.content[:1200],
            }
        )
    if citations:
        answer = "I found relevant policy text in your access scope. Review the cited sections below; this preview retrieves and cites source text but does not generate legal advice."
    else:
        answer = "No matching policy was found within your access scope."
    db.add(
        QAMessage(
            tenant_id=user.tenant_id,
            topic_id=topic.id,
            role="assistant",
            content=answer,
            citations=citations,
        )
    )
    db.commit()
    return {
        "thread_id": topic.id,
        "thread_title": topic.title,
        "question": body.question.strip(),
        "answer": answer,
        "citations": citations,
    }


@router.get("/search")
def global_search(
    q: str = "",
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    query = q.strip().casefold()
    if len(query) < 2:
        return {"items": []}
    items = []
    for policy, version in _visible_policies(db, user):
        if _metadata_only(policy, version, user):
            continue
        if query in f"{policy.code} {policy.title} {policy.department}".casefold():
            items.append(_policy_payload(db, policy, version, user))
            continue
        section = db.scalar(
            select(PolicySection)
            .where(
                PolicySection.tenant_id == user.tenant_id,
                PolicySection.version_id == version.id,
                PolicySection.content.ilike(f"%{query}%"),
            )
            .limit(1)
        )
        if section:
            item = _policy_payload(db, policy, version, user)
            item["matched_section"] = section.section_id
            items.append(item)
    return {"items": items[:10]}


@router.get("/users")
def list_users(user: User = Depends(current_user), db: Session = Depends(get_db)):
    _require_roles(user, ROLE_ADMIN)
    users = db.scalars(
        select(User).where(User.tenant_id == user.tenant_id).order_by(User.full_name)
    ).all()
    return {"items": [_user_payload(item) | {"is_active": item.is_active} for item in users]}


@router.post("/users", status_code=201)
def create_user(
    body: UserCreateBody,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    _require_roles(user, ROLE_ADMIN)
    email = body.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    if body.role not in ROLES or body.department not in DEPARTMENTS:
        raise HTTPException(status_code=422, detail="Role or department is invalid.")
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="A user with that email already exists.")
    new_user = User(
        tenant_id=user.tenant_id,
        email=email,
        full_name=body.full_name.strip(),
        password_hash=hash_password(body.password),
        role=body.role,
        department=body.department,
    )
    db.add(new_user)
    db.flush()
    _audit(db, user, "user_created", "user", new_user.id, {"role": new_user.role, "department": new_user.department})
    db.commit()
    return _user_payload(new_user)


@router.patch("/users/{user_id}/active")
def set_user_active(
    user_id: str,
    active: bool,
    user: User = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    _require_roles(user, ROLE_ADMIN)
    target = db.scalar(
        select(User).where(User.id == user_id, User.tenant_id == user.tenant_id)
    )
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.id == user.id and not active:
        raise HTTPException(status_code=409, detail="You cannot deactivate your own account.")
    target.is_active = active
    if not active:
        db.query(AppSession).filter(AppSession.user_id == target.id).delete()
    _audit(db, user, "user_activation_changed", "user", target.id, {"active": active})
    db.commit()
    return {"id": target.id, "is_active": target.is_active}


@router.get("/audit-events")
def list_audit_events(
    limit: int = 100,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    _require_roles(user, ROLE_ADMIN)
    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.tenant_id == user.tenant_id)
        .order_by(desc(AuditEvent.created_at))
        .limit(min(max(limit, 1), 200))
    ).all()
    return {
        "items": [
            {
                "id": event.id,
                "actor": _user_name(db, event.actor_id),
                "action": event.action,
                "resource_type": event.resource_type,
                "resource_id": event.resource_id,
                "details": event.details,
                "created_at": event.created_at.isoformat(),
            }
            for event in events
        ]
    }
