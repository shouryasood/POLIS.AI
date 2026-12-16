"""Create a small, synthetic starter workspace for a new installation."""

from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import (
    AuditEvent,
    AuditFinding,
    ComplianceAudit,
    DriftRecord,
    Policy,
    PolicySection,
    PolicyVersion,
    Tenant,
    User,
    new_id,
    utc_now,
)


STARTER_POLICIES = [
    {
        "code": "POL-SEC-014",
        "title": "Data Retention Policy",
        "department": "Security",
        "category": "Privacy",
        "tag": "confidential",
        "version": "2.4.0",
        "release_type": "minor",
        "review_days": 120,
        "text": [
            (
                "4.2",
                "Data retention",
                "Customer records must be retained for three (3) years following account closure, unless a longer period is required by applicable law or an active legal hold.",
            ),
            (
                "4.3",
                "Secure deletion",
                "At the end of the applicable retention period, records must be securely deleted. Deletion activities must be documented.",
            ),
        ],
    },
    {
        "code": "POL-HR-003",
        "title": "Acceptable Use Policy",
        "department": "HR",
        "category": "HR",
        "tag": "public",
        "version": "1.8.0",
        "release_type": "minor",
        "review_days": 4,
        "text": [
            (
                "1.1",
                "Purpose",
                "This policy describes the responsible use of company systems and information.",
            ),
            (
                "2.1",
                "Acceptable use",
                "Employees must use company systems for authorized business purposes and protect their account credentials.",
            ),
        ],
    },
    {
        "code": "POL-OPS-006",
        "title": "Vendor Access Standard",
        "department": "Operations",
        "category": "Security",
        "tag": "private",
        "version": "3.1.0",
        "release_type": "minor",
        "review_days": 9,
        "allowed_departments": ["Operations", "Security", "Legal"],
        "text": [
            (
                "3.1",
                "Access approval",
                "Vendor access must be approved by the policy owner and reviewed at least quarterly.",
            ),
            (
                "5.1",
                "Assessment",
                "The vendor owner must document an annual security assessment.",
            ),
        ],
    },
    {
        "code": "POL-SEC-002",
        "title": "Incident Response Plan",
        "department": "Security",
        "category": "Security",
        "tag": "admin",
        "version": "4.0.1",
        "release_type": "hotfix",
        "review_days": 300,
        "text": [
            (
                "1.1",
                "Response",
                "Security administrators coordinate incident response and preserve evidence for authorized investigations.",
            ),
        ],
    },
    {
        "code": "POL-LEG-011",
        "title": "Privacy & Data Handling",
        "department": "Legal",
        "category": "Privacy",
        "tag": "confidential",
        "version": "2.2.0",
        "release_type": "minor",
        "review_days": 13,
        "text": [
            (
                "6.1",
                "Retention limitation",
                "Personal data should be deleted after three (3) years unless a legal hold or statutory requirement applies.",
            ),
            (
                "6.2",
                "Regional obligations",
                "The stricter applicable regional privacy requirement takes precedence.",
            ),
        ],
    },
]


def seed_starter_workspace(db: Session, tenant: Tenant, admin: User) -> None:
    if db.scalar(
        select(Policy.id).where(Policy.tenant_id == tenant.id).limit(1)
    ):
        return

    active_versions: dict[str, PolicyVersion] = {}
    previous_versions: dict[str, PolicyVersion] = {}
    policies: dict[str, Policy] = {}

    for item in STARTER_POLICIES:
        policy = Policy(
            id=new_id(),
            tenant_id=tenant.id,
            code=item["code"],
            title=item["title"],
            department=item["department"],
            category=item["category"],
            owner_id=admin.id,
        )
        db.add(policy)
        db.flush()
        policies[policy.code] = policy

        if policy.code == "POL-SEC-014":
            baseline = PolicyVersion(
                id=new_id(),
                tenant_id=tenant.id,
                policy_id=policy.id,
                version="2.3.0",
                release_type="minor",
                status="superseded",
                access_tag=item["tag"],
                allowed_departments=[],
                explicit_user_ids=[],
                regulatory_frameworks=["SOC 2", "GDPR"],
                created_by=admin.id,
                effective_date=date.today() - timedelta(days=365),
                review_date=date.today() + timedelta(days=30),
            )
            db.add(baseline)
            db.flush()
            previous_versions[policy.code] = baseline

        version = PolicyVersion(
            id=new_id(),
            tenant_id=tenant.id,
            policy_id=policy.id,
            version=item["version"],
            release_type=item["release_type"],
            status="active",
            access_tag=item["tag"],
            allowed_departments=item.get("allowed_departments", []),
            explicit_user_ids=[],
            regulatory_frameworks=["SOC 2", "ISO 27001"]
            if item["tag"] != "public"
            else ["Internal"],
            supersedes_version_id=previous_versions.get(policy.code).id
            if policy.code in previous_versions
            else None,
            created_by=admin.id,
            published_at=utc_now(),
            effective_date=date.today() - timedelta(days=45),
            review_date=date.today() + timedelta(days=item["review_days"]),
        )
        db.add(version)
        db.flush()
        active_versions[policy.code] = version

        for clause_number, heading, content in item["text"]:
            db.add(
                PolicySection(
                    tenant_id=tenant.id,
                    version_id=version.id,
                    section_id=clause_number,
                    heading=heading,
                    content=content,
                )
            )

    retained_policy = policies["POL-SEC-014"]
    db.add(
        DriftRecord(
            tenant_id=tenant.id,
            policy_id=retained_policy.id,
            baseline_version_id=previous_versions["POL-SEC-014"].id,
            target_version_id=active_versions["POL-SEC-014"].id,
            severity="high",
            added_count=4,
            modified_count=2,
            removed_count=1,
            summary="The retention period changed; verify that the new duration aligns with applicable privacy requirements.",
        )
    )

    audit = ComplianceAudit(
        tenant_id=tenant.id,
        scope="all",
        standard="SOC 2",
        status="completed",
        readiness_score=86,
        pass_count=42,
        warning_count=8,
        fail_count=3,
        created_by=admin.id,
    )
    db.add(audit)
    db.flush()

    finding_seeds = [
        (
            "POL-SEC-014",
            "high",
            "Retention period needs legal review.",
            "Confirm the retention schedule against applicable privacy requirements.",
            "4.2",
        ),
        (
            "POL-OPS-006",
            "medium",
            "Annual vendor assessment evidence is not consistently recorded.",
            "Record an annual assessment and retain evidence of approval.",
            "5.1",
        ),
        (
            "POL-HR-003",
            "low",
            "The policy review owner should be confirmed.",
            "Confirm the owner and next review date.",
            "1.1",
        ),
    ]
    for code, severity, description, remediation, clause in finding_seeds:
        policy = policies[code]
        db.add(
            AuditFinding(
                tenant_id=tenant.id,
                audit_id=audit.id,
                policy_id=policy.id,
                version_id=active_versions[code].id,
                clause_number=clause,
                severity=severity,
                framework="SOC 2",
                description=description,
                quoted_clause=next(
                    section.content
                    for section in db.scalars(
                        select(PolicySection).where(
                            PolicySection.version_id
                            == active_versions[code].id
                        )
                    )
                ),
                recommended_remediation=remediation,
                assignee_id=admin.id,
                status="open",
            )
        )

    db.add(
        AuditEvent(
            tenant_id=tenant.id,
            actor_id=admin.id,
            action="starter_workspace_seeded",
            resource_type="tenant",
            resource_id=tenant.id,
            details={"synthetic_data": True},
        )
    )
    db.commit()
