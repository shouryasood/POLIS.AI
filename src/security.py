"""Password, session, and policy access-control helpers."""

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from typing import Optional

from .database import Policy, PolicyVersion, User, utc_now

PASSWORD_ITERATIONS = 600_000
ROLE_EMPLOYEE = "employee"
ROLE_MANAGER = "manager"
ROLE_AUDITOR = "auditor"
ROLE_ADMIN = "admin"
ROLES = {ROLE_EMPLOYEE, ROLE_MANAGER, ROLE_AUDITOR, ROLE_ADMIN}
ACCESS_LEVELS = {"public": 0, "private": 1, "confidential": 2, "admin": 3}


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        PASSWORD_ITERATIONS,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_text, digest_text = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        expected = base64.urlsafe_b64decode(digest_text.encode("ascii"))
        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            base64.urlsafe_b64decode(salt_text.encode("ascii")),
            int(iterations),
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def create_session_material() -> tuple[str, str]:
    return secrets.token_urlsafe(32), secrets.token_urlsafe(32)


def session_expiry() -> datetime:
    return utc_now() + timedelta(hours=8)


def can_view_policy(
    policy: Policy,
    version: PolicyVersion,
    user: User,
    approver_ids: Optional[set[str]] = None,
) -> bool:
    if user.role == ROLE_ADMIN:
        return True
    if version.access_tag == "admin":
        return False
    if user.role == ROLE_AUDITOR:
        return version.access_tag in {"public", "private", "confidential"}
    if version.access_tag == "public":
        return True
    if version.access_tag == "private":
        departments = set(version.allowed_departments or [policy.department])
        return user.department in departments or user.id in (version.explicit_user_ids or [])
    if version.access_tag == "confidential":
        return user.role == ROLE_MANAGER and (
            policy.owner_id == user.id or user.id in (approver_ids or set())
        )
    return False


def can_edit_policy(policy: Policy, version: PolicyVersion, user: User) -> bool:
    if user.role == ROLE_ADMIN:
        return True
    return (
        user.role == ROLE_MANAGER
        and policy.department == user.department
        and version.access_tag != "admin"
    )


def can_run_audits(user: User) -> bool:
    return user.role in {ROLE_AUDITOR, ROLE_ADMIN}


def access_downgrade(current_tag: str, requested_tag: str) -> bool:
    return ACCESS_LEVELS[requested_tag] < ACCESS_LEVELS[current_tag]
