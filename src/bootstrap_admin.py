"""Create the first governance administrator without storing a default password."""

import getpass
import os
import re
import sys

from sqlalchemy import select, text

from .database import SessionLocal, Tenant, User, engine, initialize_database
from .security import hash_password
from .seed_data import seed_starter_workspace


def main() -> int:
    initialize_database()
    email = input("Administrator email: ").strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        print("Enter a valid email address.", file=sys.stderr)
        return 2

    password = getpass.getpass("Administrator password (14+ characters): ")
    if len(password) < 14:
        print("Use a password with at least 14 characters.", file=sys.stderr)
        return 2
    if password != getpass.getpass("Confirm password: "):
        print("Passwords do not match.", file=sys.stderr)
        return 2

    with SessionLocal() as db:
        if db.scalar(select(User.id).limit(1)):
            print("An administrator already exists. Use the user-management screen.")
            return 1

        tenant = db.scalar(select(Tenant).limit(1))
        if tenant is None:
            tenant = Tenant(name=os.getenv("POLIS_TENANT_NAME", "Acme Corporation"))
            db.add(tenant)
            db.flush()

        admin = User(
            tenant_id=tenant.id,
            email=email,
            full_name=email.split("@", 1)[0],
            password_hash=hash_password(password),
            role="admin",
            department="Company-Wide",
            is_active=True,
        )
        db.add(admin)
        db.commit()
        db.refresh(admin)
        if engine.dialect.name == "postgresql":
            db.execute(
                text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
                {"tenant_id": tenant.id},
            )
        seed_starter_workspace(db, tenant, admin)

    print(f"Governance administrator created for {email}.")
    print("Synthetic starter policies were added; replace or remove them before production use.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
