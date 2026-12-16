# POLIS.AI

## Policy governance with clear access controls and accountable approvals

POLIS.AI is a policy-governance web application for managing policy documents, department-scoped access, approval workflows, version history, audit findings, and authorized policy search with source citations.

<!-- Replace with a screenshot, animated demo, or architecture image when available. -->
![POLIS.AI application preview](docs/assets/[demo-image].png)

<p align="center">
  <a href="[PROJECT_WEBSITE_URL]">🌐 Website</a> ·
  <a href="[DOCUMENTATION_URL]">📖 Docs</a> ·
  <a href="#local-development">📦 Installation</a> ·
  <a href="#quick-start">⚡ Quick Start</a> ·
  <a href="#features">✨ Features</a> ·
  <a href="#contributing">🤝 Contributing</a> ·
  <a href="#support">💬 Support</a>
</p>

<!-- Optional badges: replace placeholders or remove badges that do not apply. -->
<p align="center">
  <a href="[REPOSITORY_URL]"><img alt="License" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.11%2B-blue">
  <img alt="Status" src="https://img.shields.io/badge/status-[PROJECT_STATUS]-lightgrey">
</p>

---

## 💡 Purpose and Core Problem

### Policy governance needs traceable decisions and document access that follows organizational boundaries.

Policies are difficult to govern when documents, approvals, review dates, and access rules are handled separately. POLIS.AI brings policy management and review into an authenticated workspace, with access scoped by role and department and approval steps recorded as part of the workflow.

The application supports policy upload and text extraction, version history, search with authorized source citations, approval and publishing workflows, audit triage findings, and append-only activity logging. Its Q&A currently uses lexical matching; documents are not sent to an external AI provider by default.

---

## 🔄 How It Works

1. A Governance Admin bootstraps the workspace and manages users and roles.
2. A policy owner uploads a document; it remains a draft while it is reviewed.
3. Assigned approvers review the policy and record their decisions.
4. A Governance Admin publishes the policy after required approvals.
5. Authorized users search policies and review answers with source citations.
6. Activity and governance events are recorded for later review.

### Access roles

| Role | Typical access |
| --- | --- |
| Employee | Public policies and private policies allowed for their department |
| Department Manager / Policy Owner | Department-scoped policy management and drafts; confidential access as owner or assigned approver |
| Compliance / Legal Auditor | Public, private, and confidential policy review; Admin-tagged policies expose metadata only |
| Governance Admin | Workspace administration and policy publishing |

Reducing an access restriction requires separate policy-owner and Governance Admin approvals.

---

## ✨ Features

- 🏢 **Authenticated workspaces:** Organize policy governance within a workspace.
- 🔐 **Role- and department-scoped access:** Restrict policy visibility according to user role, department, and confidentiality.
- 📄 **Policy document management:** Upload documents, extract text, and keep policies as drafts until approval and publication.
- ✅ **Approval workflows:** Assign approvers and require approvals before publication or reducing access restrictions.
- 🕓 **Version history:** Track policy revisions over time.
- 🔎 **Authorized search and cited Q&A:** Search accessible policy text and return source citations.
- 🧾 **Audit triage findings:** Surface prototype checks related to policy metadata, review dates, and extracted sections.
- 📚 **Append-only activity logging:** Preserve governance activity for review.
- 🐘 **PostgreSQL production support:** Use migrations, tenant-scoped row-level security, and an append-only audit-event trigger.

---

## 🎯 Who Is POLIS.AI For?

- **Governance and compliance teams** managing policy review, approval, and publication.
- **Policy owners and department managers** responsible for maintaining department policies.
- **Employees** who need to find policies they are authorized to read.
- **Legal and audit reviewers** who need scoped access to policy content and governance history.

---

## 📦 Local Development

### Prerequisites

- Python 3.11 or newer
- PowerShell on Windows (commands below use PowerShell)
- PostgreSQL is optional for local development; the default local database is SQLite

### Install dependencies

Run these commands from the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell blocks virtual environment activation, use `\.venv\Scripts\python.exe` instead of `python` in the commands below.

Create `.env` from the development template if you do not already have one:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

For SQLite, use `POLIS_ENV=development` and `POLIS_COOKIE_SECURE=false`. Leave `POLIS_DATABASE_URL` and `POLIS_MIGRATION_DATABASE_URL` unset or commented out. No API key or PostgreSQL installation is needed for this option. The SQLite database is created under `data/`.

### Quick Start

Create the first administrator and synthetic starter workspace:

```powershell
python -m src.bootstrap_admin
```

Enter a valid email address and a unique password of at least 14 characters when prompted. Then start the server:

```powershell
python main.py
```

Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/) and check [http://127.0.0.1:8000/api/health](http://127.0.0.1:8000/api/health) for a health response. Stop the server with Ctrl+C.

The local server binds to loopback by default. Keep `data/` and uploaded policy files private. SQLite is for local development, not production.

---

## 🐘 Optional Local PostgreSQL

Install PostgreSQL for Windows using the [official installer](https://www.postgresql.org/download/windows/). Include PostgreSQL Server and Command Line Tools, and keep the server listening only on localhost. Use the port configured by your installation; `5432` is common.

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

Exit `psql` with `\q`. Set `POLIS_DATABASE_URL` in `.env`, using your actual port and URL-encoding special characters in the password:

```text
POLIS_ENV=development
POLIS_COOKIE_SECURE=false
POLIS_DATABASE_URL=postgresql+psycopg://polis_dev:<password>@127.0.0.1:5432/polisai
```

The local development role must own the database or have permission to create tables in its schema because `python -m src.bootstrap_admin` creates the development schema. Then bootstrap the administrator and start the server as described above. To return to SQLite, comment out `POLIS_DATABASE_URL` and restart the app.

If you have separate `polis_migrator` and `polis_runtime` roles and `polisai` is owned by `polis_migrator`, use the migration role in the local development `POLIS_DATABASE_URL` while bootstrapping. The runtime role intentionally cannot create the schema.

---

## 🚀 Production Database and Deployment

SQLite is intended for local development only. Production requires PostgreSQL. Alembic migrations create the schema, tenant-scoped row-level security policies, and an append-only audit-event trigger.

Configure production variables through a secret manager or protected deployment configuration. Do not commit production credentials. `.env` is excluded from Git.

```text
POLIS_ENV=production
POLIS_TENANT_NAME="[WORKSPACE_NAME]"
POLIS_HOST=127.0.0.1
POLIS_PORT=8000
POLIS_COOKIE_SECURE=true
POLIS_LOG_LEVEL=INFO
POLIS_DATA_DIR=./data
POLIS_UPLOAD_DIR=./data/uploads
POLIS_DATABASE_URL=postgresql+psycopg://<runtime-user>:<password>@<host>:5432/<database>
POLIS_MIGRATION_DATABASE_URL=postgresql+psycopg://<migration-user>:<password>@<host>:5432/<database>
```

Use separate least-privilege runtime and migration database roles, and URL-encode special characters in credentials. Bind `POLIS_HOST` only to a private interface; `127.0.0.1` is appropriate when a reverse proxy runs on the same host. Keep uploads and application data on private, persistent storage.

Apply migrations using the migration role before starting the application:

```powershell
$env:POLIS_MIGRATION_DATABASE_URL = "postgresql+psycopg://<migration-user>:<password>@<host>:5432/<database>"
python -m alembic upgrade head
```

Then set `POLIS_DATABASE_URL` to the runtime connection, create the initial administrator with `python -m src.bootstrap_admin`, and start the service behind HTTPS. Production startup refuses SQLite, insecure cookies, or a database missing application tables. The runtime role must not be a PostgreSQL superuser or have `BYPASSRLS`; grant only the database and schema operations the application needs. Never expose the database publicly or reuse development credentials.

Configure TLS, backups, restore tests, monitoring, and an appropriate document-retention policy as part of deployment. `POLIS_COOKIE_SECURE=true` requires HTTPS. Authentication tables are not protected by row-level security, so keep the application's tenant checks and database least-privilege role in place.

### Docker

The container runs as a non-root user and expects persistent storage at `/data`. Mount a durable volume there. For production, configure PostgreSQL and secure cookies; do not rely on the container's local SQLite database for durable storage.

```powershell
docker build -t [IMAGE_NAME] .
docker run --rm -p 8000:8000 -v polis-data:/data --env-file .env [IMAGE_NAME]
```

Adapt the command to your deployment environment and provide production secrets through a secret manager or protected configuration.

---

## 🔐 Security and Data Handling

- Authentication uses opaque server-side sessions, HttpOnly/SameSite cookies, CSRF tokens, and PBKDF2 password hashes.
- Policy uploads are stored privately. Keep application data and uploads on private storage with appropriate access restrictions.
- Policy text is extracted and split for authorized search; search and Q&A must respect the caller's policy permissions.
- The current API does not require `GOOGLE_API_KEY`. The key is only needed if separately enabling legacy AI integration code.
- Production credentials belong in a secret manager or protected deployment configuration, never in source control.
- Use HTTPS and `POLIS_COOKIE_SECURE=true` in production.

---

## ⚠️ Important Limitations

Audit checks are prototype triage aids for policy metadata, review dates, and extracted sections. They are not certified compliance assessments, legal advice, or a substitute for human review. Q&A currently uses lexical matching and returns authorized citations. Drafting assistance and semantic AI features require a separately assessed provider integration; no external model is called by default.

---

## 🧪 Tests

Run the focused automated tests with:

```powershell
python -m unittest tests.test_api_security tests.test_splitter
```

---

## 🗂️ Repository Map

```text
src/api.py                         FastAPI routes and application logic
src/database.py                    Database models and session management
src/security.py                    Authentication and access-control helpers
src/bootstrap_admin.py              Initial administrator and local schema setup
src/ingestion/                      Policy text ingestion and splitting
migrations/                         Alembic schema and policy migrations
web/index.html                      Web application interface
data/                               Local database and private uploads (do not commit)
tests/                              Automated tests
Dockerfile                          Container build configuration
```

---

## 🤝 Contributing

Contributions are welcome, including bug fixes, security improvements, features, and documentation updates. Please follow the project's contribution guidelines in [CONTRIBUTING.md](CONTRIBUTING.md).

Please follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report vulnerabilities privately according to [SECURITY.md](SECURITY.md); do not open a public issue.

1. Fork the repository.
2. Create a branch: `git checkout -b feat/your-change`.
3. Commit your changes: `git commit -m "feat: describe your change"`.
4. Push your branch: `git push origin feat/your-change`.
5. Open a [pull request](https://github.com/shouryasood/POLIS.AI/pulls).

---

## 🔄 Continuous Integration

Describe the project's CI provider and automated checks here: [CI_PROVIDER_AND_WORKFLOWS]. Add a workflow badge if applicable: `[CI_BADGE_MARKDOWN]`.

---

## 📜 Changelog

See [CHANGELOG.md](CHANGELOG.md), if maintained, for notable changes.

---

## 📝 License

This project is distributed under the [MIT License](LICENSE).

---

## 💬 Support

| Channel | Link |
| --- | --- |
| Documentation | [DOCUMENTATION_URL] |
| Bug reports | [GitHub Issues](https://github.com/shouryasood/POLIS.AI/issues) |
| Discussions | [GitHub Discussions](https://github.com/shouryasood/POLIS.AI/discussions) |
| Community chat | [COMMUNITY_URL] |
| Maintainer contact | [CONTACT_EMAIL_OR_URL] |
| Code of conduct | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) |
| Security reports | [SECURITY.md](SECURITY.md) |

---

<p align="center">Made with ❤️ by @shouryasood · © [2026] [SS]</p>
