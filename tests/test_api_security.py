import os
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from src.api import router
from src.database import (
    Base,
    Policy,
    PolicySection,
    PolicyVersion,
    Tenant,
    User,
    get_db,
    utc_now,
)
from src.security import hash_password


PASSWORD = "test-password-long-enough"


class PolicyAPISecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = hash_password(PASSWORD)

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.previous_upload_dir = os.environ.get("POLIS_UPLOAD_DIR")
        os.environ["POLIS_UPLOAD_DIR"] = str(Path(self.temp_dir.name) / "uploads")
        self.addCleanup(self._restore_upload_dir)

        self.engine = create_engine(
            f"sqlite:///{Path(self.temp_dir.name) / 'test.sqlite3'}",
            connect_args={"check_same_thread": False},
        )
        self.addCleanup(self.engine.dispose)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)

        self.app = FastAPI()
        self.app.include_router(router)

        def override_get_db():
            with self.Session() as session:
                yield session

        self.app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)
        self._create_workspace()

    def _restore_upload_dir(self):
        if self.previous_upload_dir is None:
            os.environ.pop("POLIS_UPLOAD_DIR", None)
        else:
            os.environ["POLIS_UPLOAD_DIR"] = self.previous_upload_dir

    def _create_workspace(self):
        with self.Session() as db:
            tenant = Tenant(name="Test workspace")
            db.add(tenant)
            db.flush()
            self.tenant_id = tenant.id
            self.users = {}
            for email, name, role, department in (
                ("admin@example.test", "Admin User", "admin", "Company-Wide"),
                ("owner@example.test", "Security Owner", "manager", "Security"),
                ("finance@example.test", "Finance Employee", "employee", "Finance"),
                ("auditor@example.test", "Auditor User", "auditor", "Legal"),
            ):
                user = User(
                    tenant_id=tenant.id,
                    email=email,
                    full_name=name,
                    password_hash=self.password_hash,
                    role=role,
                    department=department,
                    is_active=True,
                )
                db.add(user)
                db.flush()
                self.users[email] = user.id

            self.policy_ids = {}
            for code, title, access_tag, department, owner in (
                ("POL-SEC-001", "Public Handbook", "public", "Security", None),
                ("POL-SEC-002", "Private Procedure", "private", "Security", None),
                ("POL-SEC-003", "Confidential Plan", "confidential", "Security", "owner@example.test"),
                ("POL-SEC-004", "Admin Playbook", "admin", "Security", None),
            ):
                policy = Policy(
                    tenant_id=tenant.id,
                    code=code,
                    title=title,
                    department=department,
                    category="Security",
                    owner_id=self.users[owner] if owner else self.users["admin@example.test"],
                )
                db.add(policy)
                db.flush()
                self.policy_ids[code] = policy.id
                version = PolicyVersion(
                    tenant_id=tenant.id,
                    policy_id=policy.id,
                    version="1.0.0",
                    release_type="major",
                    status="active",
                    access_tag=access_tag,
                    allowed_departments=["Security"] if access_tag == "private" else [],
                    explicit_user_ids=[],
                    regulatory_frameworks=["Internal"],
                    created_by=self.users["admin@example.test"],
                    published_at=utc_now(),
                    review_date=date.today() + timedelta(days=180),
                )
                db.add(version)
                db.flush()
                db.add(
                    PolicySection(
                        tenant_id=tenant.id,
                        version_id=version.id,
                        section_id="1.1",
                        heading="Test clause",
                        content=(
                            "Public staff records are managed using routine procedures."
                            if access_tag == "public"
                            else "Garnet basil rotor protocol applies only to restricted records."
                        ),
                    )
                )
            foreign_tenant = Tenant(name="Separate workspace")
            db.add(foreign_tenant)
            db.flush()
            foreign_policy = Policy(
                tenant_id=foreign_tenant.id,
                code="POL-SEC-099",
                title="Other tenant policy",
                department="Security",
                category="Security",
            )
            db.add(foreign_policy)
            db.flush()
            self.foreign_policy_id = foreign_policy.id
            db.commit()

    def _login(self, email):
        response = self.client.post(
            "/api/auth/login", json={"email": email, "password": PASSWORD}
        )
        self.assertEqual(response.status_code, 200, response.text)
        return {"X-CSRF-Token": response.json()["csrf_token"]}

    def test_role_scope_blocks_policy_and_qa_content_leaks(self):
        self._login("finance@example.test")
        policies = self.client.get("/api/policies").json()["items"]
        codes = {item["code"] for item in policies}
        self.assertEqual(codes, {"POL-SEC-001"})
        self.assertEqual(
            self.client.get(f"/api/policies/{self.policy_ids['POL-SEC-002']}").status_code,
            404,
        )
        self.assertEqual(
            self.client.get(f"/api/policies/{self.foreign_policy_id}").status_code,
            404,
        )
        response = self.client.post(
            "/api/qa/ask",
            headers=self._login("finance@example.test"),
            json={"question": "Garnet basil rotor protocol"},
        )
        self.assertEqual(response.status_code, 201, response.text)
        self.assertEqual(response.json()["citations"], [])

        self._login("auditor@example.test")
        auditor_policies = self.client.get("/api/policies").json()["items"]
        admin_record = next(item for item in auditor_policies if item["code"] == "POL-SEC-004")
        self.assertTrue(admin_record["metadata_only"])
        detail = self.client.get(f"/api/policies/{self.policy_ids['POL-SEC-004']}")
        self.assertEqual(detail.json()["sections"], [])

        self._login("admin@example.test")
        admin_codes = {item["code"] for item in self.client.get("/api/policies").json()["items"]}
        self.assertEqual(
            admin_codes,
            {"POL-SEC-001", "POL-SEC-002", "POL-SEC-003", "POL-SEC-004"},
        )

    def test_csrf_and_two_distinct_approvals_for_access_downgrade(self):
        manager_headers = self._login("owner@example.test")
        path = f"/api/policies/{self.policy_ids['POL-SEC-003']}/access-change"
        request = self.client.post(path, json={"requested_tag": "public"})
        self.assertEqual(request.status_code, 403)

        request = self.client.post(
            path, headers=manager_headers, json={"requested_tag": "public"}
        )
        self.assertEqual(request.status_code, 201, request.text)
        request_id = request.json()["id"]
        approval_path = f"/api/access-requests/{request_id}/approve"
        owner_approval = self.client.post(
            approval_path,
            headers=manager_headers,
            data={"approval_type": "owner"},
        )
        self.assertEqual(owner_approval.status_code, 200, owner_approval.text)
        self.assertEqual(owner_approval.json()["status"], "pending")

        admin_headers = self._login("admin@example.test")
        admin_approval = self.client.post(
            approval_path,
            headers=admin_headers,
            data={"approval_type": "admin"},
        )
        self.assertEqual(admin_approval.status_code, 200, admin_approval.text)
        self.assertEqual(admin_approval.json()["status"], "approved")

        with self.Session() as db:
            version = db.scalar(
                select(PolicyVersion).where(
                    PolicyVersion.policy_id == self.policy_ids["POL-SEC-003"]
                )
            )
            self.assertEqual(version.access_tag, "public")

    def test_uploaded_version_requires_approval_before_publishing(self):
        headers = self._login("owner@example.test")
        upload = self.client.post(
            "/api/policies",
            headers=headers,
            files={"file": ("policy.txt", b"2.1 Access\nAuthorized use only.", "text/plain")},
            data={
                "title": "Public Handbook",
                "code": "POL-SEC-001",
                "department": "Security",
                "category": "Security",
                "version": "2.0.0",
                "release_type": "minor",
                "access_tag": "public",
                "effective_date": date.today().isoformat(),
                "review_date": (date.today() + timedelta(days=365)).isoformat(),
                "supersedes": "POL-SEC-001",
                "approver_emails": "auditor@example.test",
            },
        )
        self.assertEqual(upload.status_code, 201, upload.text)
        version_id = upload.json()["policy"]["version_id"]
        self.assertEqual(upload.json()["policy"]["status"], "draft")

        submitted = self.client.post(
            f"/api/policy-versions/{version_id}/actions",
            headers=headers,
            json={"action": "submit"},
        )
        self.assertEqual(submitted.status_code, 200, submitted.text)
        self.assertEqual(submitted.json()["status"], "in_review")

        admin_headers = self._login("admin@example.test")
        premature_publish = self.client.post(
            f"/api/policy-versions/{version_id}/actions",
            headers=admin_headers,
            json={"action": "publish"},
        )
        self.assertEqual(premature_publish.status_code, 409)

        approver_headers = self._login("auditor@example.test")
        approval = self.client.post(
            f"/api/policy-versions/{version_id}/approve",
            headers=approver_headers,
        )
        self.assertEqual(approval.status_code, 200, approval.text)
        admin_headers = self._login("admin@example.test")
        published = self.client.post(
            f"/api/policy-versions/{version_id}/actions",
            headers=admin_headers,
            json={"action": "publish"},
        )
        self.assertEqual(published.status_code, 200, published.text)
        self.assertEqual(published.json()["status"], "active")

        employee_headers = self._login("finance@example.test")
        policies = self.client.get("/api/policies", headers=employee_headers).json()["items"]
        active = next(item for item in policies if item["code"] == "POL-SEC-001")
        self.assertEqual(active["version"], "2.0.0")

    def test_drafting_notes_are_saved_and_updated(self):
        headers = self._login("admin@example.test")
        created = self.client.post(
            "/api/drafts",
            headers=headers,
            json={
                "title": "Notes round-trip",
                "content": "Draft policy text.",
                "drafting_notes": "Legal requested a retention rationale.",
            },
        )
        self.assertEqual(created.status_code, 201, created.text)
        draft_id = created.json()["id"]
        self.assertEqual(
            created.json()["drafting_notes"],
            "Legal requested a retention rationale.",
        )
        updated = self.client.patch(
            f"/api/drafts/{draft_id}",
            headers=headers,
            json={"drafting_notes": "Reviewed with the security owner."},
        )
        self.assertEqual(updated.status_code, 200, updated.text)
        self.assertEqual(
            updated.json()["drafting_notes"],
            "Reviewed with the security owner.",
        )


if __name__ == "__main__":
    unittest.main()
