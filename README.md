


<p align="center">
  <strong>Authorized web application security assessment platform</strong>
</p>

PENTURION combines project management, scoped authorization, scan orchestration, evidence collection, vulnerability analysis, and PDF report generation in a single dashboard.

> [!IMPORTANT]
> PENTURION is for systems you own or are explicitly authorized to assess. It does not grant permission to test any target.

---

## Table of Contents

- [Overview](#overview)
- [Core Capabilities](#core-capabilities)
- [Architecture](#architecture)
- [Technology Stack](#technology-stack)
- [Security Agents](#security-agents)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [Configuration](#configuration)
- [Running the Application](#running-the-application)
- [Database and Migrations](#database-and-migrations)
- [Testing](#testing)
- [API Reference](#api-reference)
- [Responsible Use](#responsible-use)
- [Development Roadmap](#development-roadmap)
- [Contributing](#contributing)
- [Author](#author)

---

## Overview

PENTURION is a full-stack security assessment workspace built around an authorization-first workflow. A user creates a project, registers a target, submits an authorization request, and runs an approved scan. Findings are linked to the scan, can be triaged, and are included in generated assessment reports.

The platform is implemented with:

- A React 19 and TypeScript dashboard
- A FastAPI REST API
- SQLAlchemy models backed by SQLite
- Alembic schema migrations
- A polling background worker
- A dependency-aware security agent registry
- ReportLab-based PDF report generation

The project is under active development. APIs and workflows may evolve.

---

## Core Capabilities

### Assessment Management

- JWT-authenticated user registration and login
- Project and target management
- Authorization requests and approval/rejection workflows
- Authorization expiry and revocation metadata
- Scan creation, ownership, lifecycle, cancellation, and worker lease tracking
- Dashboard views for projects, targets, scans, and findings

### Scoped Scanning

- Scope validation before scan execution
- Dedicated authorization request binding for scans
- Host discovery and live-host filtering
- DNS and subdomain reconnaissance
- Port and service discovery
- Web crawling and JavaScript asset discovery
- Rate-limited, timeout-controlled agent execution
- Scan heartbeat and cancellation support
- Per-agent execution timelines and retry tracking

### Findings and Reporting

- Structured finding storage
- Finding status and report selection
- CVSS score support
- Finding analysis and tailored remediation steps
- Severity summaries
- Formal PDF reports with scope, evidence, findings, and agent timelines
- Technical and executive-style report configuration

### Dashboard

- Light and dark themes
- Authentication-aware routing
- Project and target views
- Scan status and agent timelines
- Severity visualization
- Findings management
- PDF report generation
- User settings

---

## Architecture

```text
+-------------------+         HTTP / JSON          +--------------------+
| React Dashboard   | ----------------------------> | FastAPI REST API   |
| React Router      | <---------------------------- | JWT authentication |
| Recharts / Lucide |                                | Pydantic schemas   |
+-------------------+                                +---------+----------+
                                                               |
                                                               | SQLAlchemy
                                                               v
                                                     +--------------------+
                                                     | SQLite database    |
                                                     | data/penturion.db  |
                                                     +---------+----------+
                                                               |
                                                               | queued scans
                                                               v
                                                     +--------------------+
                                                     | Background worker  |
                                                     | app/worker.py      |
                                                     +---------+----------+
                                                               |
                                                               | ordered agents
                                                               v
                                                     +--------------------+
                                                     | Agent orchestrator |
                                                     | Scope + rate limits|
                                                     | evidence + findings|
                                                     +--------------------+
                                                               |
                                                               v
                                                     +--------------------+
                                                     | PDF report service |
                                                     +--------------------+
```

The backend exposes versioned endpoints under `/api/v1`. FastAPI serves the API while the worker polls the database for queued work. The frontend communicates with the API using the configured `VITE_API_BASE_URL`.

---

## Technology Stack

| Area | Technologies |
|---|---|
| Frontend | React 19, TypeScript 6, Vite 8, React Router 7 |
| UI | Lucide React, Recharts |
| Backend | Python, FastAPI, Pydantic 2, SQLAlchemy 2 |
| Authentication | JWT, Argon2 password hashing |
| Database | SQLite, Alembic |
| Background execution | Python polling worker |
| Reports | ReportLab |
| Testing | pytest, pytest-asyncio |
| Tooling | oxlint, npm, Git |

---

## Security Agents

PENTURION uses an immutable agent registry with dependency, timeout, network, retry, and scope metadata.

| ID | Agent | Primary purpose |
|---|---|---|
| A01 | Subdomain Discovery | Passive subdomain discovery |
| A02 | DNS Enumeration | DNS records and configuration |
| A03 | Live Host Discovery | Reachable web host discovery |
| A04 | Port Scanning | Open ports and service identification |
| A05 | Web Crawling | Application URLs and endpoints |
| A06 | Technology Fingerprinting | Framework, server, CMS, and technology detection |
| A07 | Directory Discovery | Common application directories and paths |
| A08 | Sensitive File Discovery | Exposed configuration, backup, and document candidates |
| A09 | JavaScript Discovery | JavaScript asset discovery |
| A10 | Secret and Credential Analysis | Exposed secret and credential candidates |
| A11 | Security Headers Analysis | HTTP security response headers |
| A12 | TLS Configuration Analysis | Certificate and TLS configuration |
| A13 | CVE Detection | Potentially vulnerable technologies and services |
| A14 | Information Disclosure | Sensitive information and error details |
| A15 | Cookie Security | Cookie security attributes |
| A16 | HTTP Method Analysis | Supported HTTP methods |
| A17 | Active Parameter Analysis | Reflection, open redirect, and database error indicators |

Agent execution is scoped, timeout-controlled, and tracked in the database. The registry is defined in [`backend/app/scanners/registry.py`](backend/app/scanners/registry.py).

---

## Project Structure

```text
Penturion/
├── backend/
│   ├── app/
│   │   ├── api/routes/          # Versioned FastAPI route modules
│   │   ├── core/                # Database and security helpers
│   │   ├── evidence/            # Evidence storage
│   │   ├── findings/            # Finding analysis and CVSS support
│   │   ├── models/              # SQLAlchemy models
│   │   ├── reports/             # PDF report generation
│   │   ├── scanners/
│   │   │   ├── adapters/        # Scanner adapters
│   │   │   ├── checks/          # Security checks
│   │   │   ├── recon/           # Reconnaissance agents
│   │   │   └── transport/       # Network transport helpers
│   │   ├── schemas/             # Pydantic request and response models
│   │   ├── services/            # Application workflows
│   │   ├── config.py
│   │   ├── main.py
│   │   └── worker.py
│   ├── alembic/                 # Migration history
│   ├── tests/                   # Backend test suite
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/                 # Typed API client modules
│   │   ├── auth/                # Authentication context and routing
│   │   ├── components/
│   │   ├── pages/
│   │   ├── theme/
│   │   └── types/
│   ├── .env
│   └── package.json
├── data/
│   └── penturion.db
├── docs/
├── .env
└── README.md
```

---

## Getting Started

### Prerequisites

- Git
- Python 3.11 or newer
- Node.js 20 or newer
- npm

### Clone

```bash
git clone https://github.com/ScriptedByArun47/Penturion.git
cd Penturion
```

### Backend Setup

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Create the root `.env` file if it does not already exist:

```dotenv
JWT_SECRET_KEY=replace-with-a-long-random-secret
ACCESS_TOKEN_EXPIRE_MINUTES=15
```

The backend settings require `JWT_SECRET_KEY`. Generate a suitable development secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Start the API:

```bash
cd backend
source .venv/bin/activate
uvicorn app.main:app --reload
```

The API will normally be available at `http://127.0.0.1:8000`, with interactive documentation at `http://127.0.0.1:8000/docs`.

### Frontend Setup

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

The dashboard will normally be available at `http://localhost:5173`.

### Start the Worker

Open a third terminal:

```bash
cd backend
source .venv/bin/activate
python -m app.worker
```

The worker polls SQLite every five seconds and processes authorized queued scans.

---

## Configuration

### Backend Environment

Backend settings are loaded from the repository-root `.env`.

| Variable | Required | Default | Purpose |
|---|---:|---|---|
| `JWT_SECRET_KEY` | Yes | None | Signs access tokens |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | No | `15` | Access-token lifetime |
| `DATABASE_URL` | No | `data/penturion.db` | SQLAlchemy database URL |
| `DATA_DIR` | No | `data/` | Application data directory |
| `TOOLS_BIN_DIR` | No | None | Optional external tool directory |
| `DIRECTORY_WORDLIST_PATH` | No | None | Optional directory-discovery wordlist |
| `CVE_FEED_PATH` | No | None | Optional CVE feed path |
| `LOG_LEVEL` | No | `INFO` | Application log level |

### Frontend Environment

The frontend is configured in `frontend/.env`:

```dotenv
VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1
```

Restart Vite after changing environment variables.

---

## Running the Application

For a complete local setup, run all three processes:

| Terminal | Directory | Command |
|---|---|---|
| API | `backend/` | `uvicorn app.main:app --reload` |
| Worker | `backend/` | `python -m app.worker` |
| Dashboard | `frontend/` | `npm run dev` |

Useful checks:

```bash
curl http://127.0.0.1:8000/api/v1/health
```

```bash
npm run build
```

---

## Database and Migrations

PENTURION uses SQLite by default and stores the database at `data/penturion.db`.

Create or apply migrations from the backend directory:

```bash
cd backend
source .venv/bin/activate
alembic upgrade head
```

Create a migration after model changes:

```bash
alembic revision --autogenerate -m "describe the schema change"
```

The API lifespan also performs guarded schema updates for several existing SQLite installations. Alembic remains the source of truth for migration history.

---

## Testing

Run the backend tests:

```bash
cd backend
source .venv/bin/activate
pytest -q
```

Run focused suites while developing:

```bash
pytest tests/test_auth.py tests/test_authorization.py tests/test_scans.py -q
pytest tests/scanners -q
```

Run frontend checks:

```bash
cd frontend
npm run build
npm run lint
```

---

## API Reference

FastAPI automatically publishes interactive documentation at:

- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

Primary route groups include:

| Route group | Purpose |
|---|---|
| `/api/v1/auth` | Registration and login |
| `/api/v1/projects` | Project management |
| `/api/v1/targets` | Target registration |
| `/api/v1/authorization` | Authorization requests and review |
| `/api/v1/scans` | Scan creation, status, cancellation, and timelines |
| `/api/v1/findings` | Finding listing and updates |
| `/api/v1/reports` | Report configuration and PDF export |
| `/api/v1/settings` | User settings |
| `/api/v1/health` | API health check |

Protected endpoints require:

```text
Authorization: Bearer <access-token>
```

---

## Responsible Use

Before running PENTURION:

- Test only systems you own or have explicit written permission to assess.
- Record a precise scope and approved testing window.
- Avoid destructive, denial-of-service, or production-impacting tests.
- Respect target rate limits and legal restrictions.
- Protect accounts, tokens, evidence, findings, and reports.
- Validate automated findings manually.
- Use responsible disclosure procedures for third-party issues.

PENTURION can produce false positives and false negatives. Reports are decision-support artifacts and are not a substitute for manual validation by qualified security professionals.

---

## Development Roadmap

- Expand scanner coverage and finding quality
- Improve resumable and distributed worker execution
- Add richer finding lifecycle workflows
- Enhance report customization and evidence management
- Add storage backends beyond SQLite
- Improve multi-user roles and administration
- Add CI/CD quality gates and containerized deployment
- Expand automated test coverage

---

## Contributing

Contributions are welcome. Before substantial changes:

1. Open an issue describing the problem or proposed feature.
2. Discuss API, database, scope, or security-impacting changes first.
3. Keep changes focused and add or update relevant tests.
4. Run the backend test suite and frontend checks.
5. Do not include credentials, private targets, evidence, or sensitive findings in commits.

When reporting a vulnerability in PENTURION itself, provide a responsible reproduction and avoid publicly publishing exploitable details before a fix is available.

---

## Author

**Arun Kumar**

- GitHub: [@ScriptedByArun47](https://github.com/ScriptedByArun47)
- Repository: [ScriptedByArun47/Penturion](https://github.com/ScriptedByArun47/Penturion)

PENTURION is a cybersecurity project focused on authorized web application assessment workflows.
