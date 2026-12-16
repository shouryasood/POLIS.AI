# POLIS.AI

POLIS.AI is a policy-governance web application with authenticated workspaces, role- and department-scoped policy access, version history, approval workflows, policy search, extractive Q&A citations, audit findings, and append-only activity logging.

## Local development

The quickest way to run the app is with its default SQLite database; PostgreSQL is optional for local development. These commands use PowerShell on Windows. Run them from the repository root.

1. Install Python 3.11 or newer, then create and activate a virtual environment:

   ```powershell
   py -m venv .venv
   ```

   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, use `.\.venv\Scripts\python.exe` instead of `python` in the commands below.

2. Install dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

3. Create `.env` from the development template only if you do not already have a `.env`:

   ```powershell
   if (-not (Test-Path .env)) { Copy-Item .env.example .env }
   ```

   For SQLite, ensure `.env` has `POLIS_ENV=development` and `POLIS_COOKIE_SECURE=false`, and that `POLIS_DATABASE_URL` and `POLIS_MIGRATION_DATABASE_URL` are absent or commented out. Do not overwrite an existing `.env`; it may contain local settings. No API key or PostgreSQL installation is needed for this option.

4. Create the first administrator and synthetic starter workspace:

   ```powershell
   python -m src.bootstrap_admin
   ```

   Enter a valid email address and a unique password of at least 14 characters when prompted. The SQLite database is created under `data/`.

5. Start the web server:

   ```powershell
   python main.py
   ```

   Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/). Check [http://127.0.0.1:8000/api/health](http://127.0.0.1:8000/api/health) for a health response. Stop the server with Ctrl+C.

The local server binds to loopback by default. Keep `data/` and uploaded policy files private. SQLite is for local development, not production.

### Optional: use local PostgreSQL

Install PostgreSQL for Windows using the [PostgreSQL Windows installer](https://www.postgresql.org/download/windows/). Include **PostgreSQL Server** and **Command Line Tools**, and keep the server listening only on localhost. Note the port configured by the installer; it is commonly `5432`, but use your actual port.

Connect as the PostgreSQL administrator, replacing `18` with your installed major version and `5432` with your server's port:

```powershell
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h 127.0.0.1 -p 5432 -U postgres -d postgres
```

At the `postgres=#` prompt, create a local development role and database. `\password` prompts for the password without echoing it:

```sql
CREATE ROLE polis_dev LOGIN;
```

```text
\password polis_dev
```

```sql
CREATE DATABASE polisai OWNER polis_dev;
```

Exit `psql` with `\q`. In `.env`, use the actual port and the password chosen above:

```text
POLIS_ENV=development
POLIS_COOKIE_SECURE=false
POLIS_DATABASE_URL=postgresql+psycopg://polis_dev:<password>@127.0.0.1:5432/polisai
```

Keep the password private; URL-encode special characters in it. The local development role must own the database (or otherwise have permission to create tables in its schema), because `python -m src.bootstrap_admin` creates the development schema. Then run steps 4 and 5 above. To return to SQLite, comment out `POLIS_DATABASE_URL` and restart the app.

If you already created separate `polis_migrator` and `polis_runtime` roles and the `polisai` database is owned by `polis_migrator`, use the **migration role** in the local development `POLIS_DATABASE_URL` while bootstrapping; the runtime role intentionally cannot create the schema. Set the URL's port to the PostgreSQL port shown by your installation. Keep the two-role configuration for production as described below.

## Database and production setup

SQLite is intended for local development only. Production requires PostgreSQL. The Alembic migrations create the schema, tenant-scoped row-level security policies, and an append-only audit-event trigger.

Use `.env.example` only for local development. Production settings and credentials belong in a secret manager or protected deployment configuration, never in source control. The real `.env` is excluded from Git.

Configure production variables through a secret manager or protected deployment configuration:

```text
POLIS_ENV=production
POLIS_TENANT_NAME="POLIS.AI Workspace"
POLIS_HOST=127.0.0.1
POLIS_PORT=8000
POLIS_COOKIE_SECURE=true
POLIS_LOG_LEVEL=INFO
POLIS_DATA_DIR=./data
POLIS_UPLOAD_DIR=./data/uploads
POLIS_DATABASE_URL=postgresql+psycopg://<runtime-user>:<password>@<host>:5432/<database>
POLIS_MIGRATION_DATABASE_URL=postgresql+psycopg://<migration-user>:<password>@<host>:5432/<database>
```

Use different least-privilege runtime and migration database roles and URL-encode special characters in credentials. Configure `POLIS_HOST` to bind only on a private interface; `127.0.0.1` is appropriate when a reverse proxy runs on the same host. Keep uploads and application data on private, persistent storage. The current API does not require `GOOGLE_API_KEY`; the key is only needed if separately enabling legacy AI integration code.

Apply migrations before starting the application, using the migration role:

```powershell
$env:POLIS_MIGRATION_DATABASE_URL = "postgresql+psycopg://<migration-user>:<password>@<host>:5432/<database>"
python -m alembic upgrade head
```

Then set `POLIS_DATABASE_URL` to the runtime connection, create the initial administrator with `python -m src.bootstrap_admin`, and start the service behind HTTPS. Production startup refuses SQLite, insecure cookies, or a database missing application tables. The runtime role must not be a PostgreSQL superuser or have `BYPASSRLS`; grant only the database/schema operations the application needs. Never expose the database publicly or reuse development credentials. Configure TLS, backups, restore tests, monitoring, and an appropriate document-retention policy as part of deployment.

`POLIS_COOKIE_SECURE=true` requires HTTPS. The API sets tenant context for PostgreSQL requests and applies RLS to tenant-owned business tables. Authentication tables are not RLS-protected, so retain the application’s tenant checks and least-privilege database role.

## Access and workflow controls

- **Employee:** public policies and private policies allowed for their department.
- **Department Manager / Policy Owner:** department-scoped policy management and drafts; confidential access only as owner or assigned approver.
- **Compliance / Legal Auditor:** public, private, and confidential policy review; Admin-tagged policies expose metadata only.
- **Governance Admin:** workspace administration and policy publishing.
- Policy uploads are stored privately and remain drafts until assigned approvers approve them and a Governance Admin publishes them.
- Reducing an access restriction requires separate policy-owner and Governance Admin approvals. Authentication uses opaque server-side sessions, HttpOnly/SameSite cookies, CSRF tokens, and PBKDF2 password hashes.
- Policy text is extracted and split for authorized search. Q&A uses lexical matching and returns authorized source citations; it does not send documents to an external AI provider.

## Important limitations

The audit checks are prototype triage aids for policy metadata, review dates, and extracted sections. They are not certified compliance assessments, legal advice, or a substitute for human review. Drafting assistance and semantic AI features require a separately assessed provider integration; no external model is called by default.

## Tests

Run the focused automated tests with:

```powershell
python -m unittest tests.test_api_security tests.test_splitter
```

## Docker

The container runs as a non-root user and expects persistent storage at `/data`. Mount a durable volume there. For production, configure PostgreSQL and the secure-cookie environment described above; do not rely on the container’s local SQLite database for durable storage.
