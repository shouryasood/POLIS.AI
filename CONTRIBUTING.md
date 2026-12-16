# Contributing to POLIS.AI

First off, thank you for taking the time to contribute to POLIS.AI.

POLIS.AI is an open-source policy-governance web application for managing policy documents, department-scoped access, approval workflows, version history, audit findings, and authorized search with source citations. Contributions of every size are welcome, including bug fixes, security improvements, tests, features, and documentation updates.

---

## Code of Conduct

Please be respectful and constructive in issues, pull requests, discussions, and other project spaces. By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

Report unacceptable behavior through the private channels listed in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## Repository Overview

POLIS.AI is a Python and FastAPI application with a static web frontend:

```text
POLIS.AI/
├── main.py                    # FastAPI application entry point
├── src/
│   ├── api.py                 # Routes and application logic
│   ├── database.py            # Database models and session management
│   ├── security.py            # Authentication and access-control helpers
│   ├── bootstrap_admin.py     # Initial administrator setup
│   ├── ingestion/             # Document ingestion and text splitting
│   ├── retrieval/             # Vector storage support
│   ├── workflows/             # Workflow graph support
│   └── utils/                 # Shared project utilities
├── migrations/                # Alembic migrations and PostgreSQL policies
├── web/
│   ├── index.html             # Web application interface
│   └── static/                # Frontend assets
├── tests/                     # Automated unittest suites
├── data/                      # Local SQLite database and private uploads
├── requirements.txt           # Python dependencies
└── Dockerfile                 # Container configuration
```

The default local database is SQLite. PostgreSQL is supported for production and may be used for local development.

---

## Getting Started (Local Development)

### Prerequisites

- Python 3.11 or newer
- Git
- PowerShell on Windows; the commands below use Windows paths
- PostgreSQL is optional for local development

### 1. Fork and Clone

1. Fork the repository on GitHub: <https://github.com/shouryasood/POLIS.AI>
2. Clone your fork:

```powershell
git clone https://github.com/<your-username>/POLIS.AI.git
cd POLIS.AI
```

3. Add the upstream repository:

```powershell
git remote add upstream https://github.com/shouryasood/POLIS.AI.git
git fetch upstream
```

### 2. Create a Virtual Environment

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks virtual environment activation, use `.\.venv\Scripts\python.exe` directly in the commands below.

### 3. Configure the Environment

Create `.env` from the development template if a template is available:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

For local SQLite development, use:

```text
POLIS_ENV=development
POLIS_COOKIE_SECURE=false
POLIS_HOST=127.0.0.1
POLIS_PORT=8000
POLIS_LOG_LEVEL=INFO
POLIS_DATA_DIR=./data
POLIS_UPLOAD_DIR=./data/uploads
```

Leave `POLIS_DATABASE_URL` and `POLIS_MIGRATION_DATABASE_URL` unset or commented out. Do not commit `.env`, database files, uploads, credentials, or API keys.

### 4. Bootstrap and Run

Create the local administrator and starter workspace:

```powershell
python -m src.bootstrap_admin
```

Use a valid email address and a unique password of at least 14 characters. Then start the server:

```powershell
python main.py
```

Open:

- Application: <http://127.0.0.1:8000/>
- Health check: <http://127.0.0.1:8000/api/health>
- Interactive API docs: <http://127.0.0.1:8000/docs>

Stop the server with `Ctrl+C`.

For a local PostgreSQL setup or production deployment configuration, follow the instructions in [README.md](README.md).

### 5. Run the Application in Docker

```powershell
docker build -t [IMAGE_NAME] .
docker run --rm -p 8000:8000 -v polis-data:/data --env-file .env [IMAGE_NAME]
```

Use a PostgreSQL database and durable persistent storage for deployments outside local development.

---

## How Can I Contribute?

### Looking for Issues

Before starting work, search the existing [issues](https://github.com/shouryasood/POLIS.AI/issues) and [discussions](https://github.com/shouryasood/POLIS.AI/discussions). Look for [`good first issue`](https://github.com/shouryasood/POLIS.AI/labels/good%20first%20issue) or [`help wanted`](https://github.com/shouryasood/POLIS.AI/labels/help%20wanted) labels if available.

You can also browse:

- [`good first issue`](https://github.com/shouryasood/POLIS.AI/labels/good%20first%20issue)
- [`help wanted`](https://github.com/shouryasood/POLIS.AI/labels/help%20wanted)
- [GitHub Discussions](https://github.com/shouryasood/POLIS.AI/discussions)

### Reporting Bugs

Please do not file a duplicate issue. Search existing issues first, then open a [new bug report](https://github.com/shouryasood/POLIS.AI/issues/new).

Include:

- A concise description of the bug
- Minimal reproduction steps
- Expected and actual behavior
- Screenshots or sanitized logs when useful
- Python, operating system, and database environment
- Relevant `POLIS.AI` package or commit version

For bug, feature, or security issue templates, use [ISSUE_TEMPLATE_DIRECTORY](.github/ISSUE_TEMPLATE/) when available.

### Suggesting Enhancements

Feature requests and architectural ideas are welcome. Open an issue or start a discussion and clearly explain:

- The problem or workflow that should improve
- Your proposed behavior
- Relevant access-control and governance implications
- Possible alternatives and tradeoffs
- Any migration or backward-compatibility concerns

For policy-search or AI-related changes, describe how authorization and source citations must remain correct. Never send private policy content to an external provider unless that behavior is explicitly implemented and disclosed.

### Reporting Security Issues

Do not disclose sensitive vulnerabilities in a public issue. Follow the [security reporting policy](SECURITY.md) and use one of its private reporting channels.

Include affected components, reproduction steps, impact, and any suggested mitigation. Keep credentials and real policy data out of reports.

---

## Pull Request Workflow

1. **Update or create an issue**:

   Reference `[ISSUE_NUMBER]` in the pull request description when applicable.

2. **Create a focused branch**:

```powershell
git checkout main
git pull upstream main
git checkout -b feat/your-feature-name
# or
git checkout -b fix/your-bugfix-name
```

Replace `main` if the project uses another active release branch: `[ACTIVE_BRANCH_NAME]`.

3. **Make scoped changes**:

   Follow existing patterns and keep commits logically separated. Preserve role checks, tenant boundaries, audit behavior, and private-storage protections.

4. **Follow conventional commit messages**:

```text
feat: add [feature-description]
fix: correct [bug-description]
docs: update [documentation-description]
test: add coverage for [behavior-description]
refactor: simplify [component-description]
security: enforce [security-control-description]
```

Example:

```text
feat: add department policy filtering
fix: prevent unauthorized draft downloads
docs: clarify PostgreSQL migration setup
test: add approval workflow scenarios
```

5. **Run automated tests**:

```powershell
python -m unittest tests.test_api_security tests.test_splitter
python -m unittest discover -s tests -t .
```

Run the smallest relevant tests first, then the full suite when changes affect shared code or access control.

6. **Verify the application**:

```powershell
python main.py
```

Check <http://127.0.0.1:8000/api/health> and exercise the relevant UI or API workflow. For database changes, verify migrations in both SQLite and PostgreSQL where applicable.

7. **Push and open a pull request**:

```powershell
git push origin feat/your-feature-name
```

Open the pull request against `main` or `[ACTIVE_BRANCH_NAME]` and complete [PULL_REQUEST_TEMPLATE_URL](.github/PULL_REQUEST_TEMPLATE.md) if maintained.

Include:

- A summary of the change
- Related issue numbers
- Tests and manual verification performed
- Database migration or deployment steps
- Screenshots for visual changes
- Known limitations or follow-up work

---

## Coding and Testing Guidance

- Use Python 3.11-compatible syntax and follow the style already present in the file.
- Keep FastAPI routes, database models, security checks, and frontend behavior separated appropriately.
- Use parameterized ORM or SQL operations; do not interpolate untrusted input.
- Preserve authentication, CSRF, role, department, tenant, and confidential-policy boundaries.
- Do not log passwords, sessions, cookies, database credentials, or private document contents.
- Keep development data in `data/` private and never commit it.
- Add or update focused tests for new behavior and access-control edge cases.
- Update [README.md](README.md) and directly related documentation when setup or behavior changes.
- Run migrations before reviewing a database-change pull request against a fresh database.

---

## Database Changes

Create or update Alembic migrations in `migrations/versions/` for schema changes. Test migrations from a clean database and in an environment that matches the target database engine.

Example SQLite migration check:

```powershell
$env:POLIS_ENV = "development"
python -m alembic upgrade head
```

For PostgreSQL, use a dedicated migration role and set `POLIS_MIGRATION_DATABASE_URL` through protected configuration. Never run migration commands with production credentials directly in source code or commit output containing secrets.

---

## Communication and Community

Need help or want to discuss an idea before coding?

- GitHub Discussions: <https://github.com/shouryasood/POLIS.AI/discussions>
- Bug reports: <https://github.com/shouryasood/POLIS.AI/issues>
- Community chat: [COMMUNITY_CHAT_URL]
- Maintainer contact: [CONTRIBUTOR_CONTACT_EMAIL](mailto:[CONTRIBUTOR_CONTACT_EMAIL])
- Project documentation: [DOCUMENTATION_URL]

Thank you for helping make POLIS.AI safer and more useful for policy governance.
