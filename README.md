# SENTRIX — Autonomous Security Engineering

> **Agentic AI-powered cybersecurity platform designed to secure AI-generated and vibe-coded applications.**

## What is SENTRIX?

Modern developers increasingly use AI coding tools (Cursor, Lovable, Bolt, v0, etc.) to generate full-stack applications rapidly. Security is frequently overlooked during this rapid generation process, leaving behind hardcoded secrets, broken access controls, injection vectors, and insecure configurations.

SENTRIX is an autonomous security engineering platform—not just another static vulnerability scanner. It is being built as a multi-agent system capable of:

1. **Analysing** application source code and understanding system architecture.
2. **Identifying** vulnerabilities and insecure configurations.
3. **Validating** discovered vulnerabilities through controlled, isolated testing.
4. **Prioritising** security risks based on exploitability and impact.
5. **Generating** targeted security patches.
6. **Verifying** that proposed fixes actually resolve vulnerabilities without breaking functionality.
7. **Producing** detailed, actionable security engineering reports.

## Technology Stack

### Frontend
- **React 19** + **TypeScript**
- **Vite** (build tool & dev server)
- **Tailwind CSS** (dark, minimalist cybersecurity UI)
- **React Router** (client-side routing)
- **Lucide React** (iconography)

### Backend
- **Python 3.11+**
- **FastAPI** (REST API & OpenAPI)
- **Pydantic v2** (validation & settings)
- **Uvicorn** (ASGI server)

### Planned AI & Infrastructure (Future Milestones)
- **LangGraph** for multi-agent orchestration
- **Provider-independent LLM interfaces**
- **PostgreSQL** for persistent storage
- **Redis** for asynchronous job queues and event processing
- **Docker** for isolated, sandboxed security testing

## Repository Structure

```text
sentrix/
├── frontend/               # React + TypeScript + Tailwind CSS dashboard
│   ├── src/
│   │   ├── components/     # Reusable UI, layout, and dashboard components
│   │   ├── pages/          # Overview, Projects, Security Scans, Settings
│   │   ├── hooks/          # Custom React hooks (e.g. backend health)
│   │   ├── services/       # API client & typed service layer
│   │   ├── types/          # Shared TypeScript interfaces
│   │   └── lib/            # Utilities
│   └── package.json
├── backend/                # FastAPI application
│   ├── app/
│   │   ├── api/routes/     # Health, Projects, Scans endpoints
│   │   ├── core/           # Config, structured logging, exceptions
│   │   ├── models/         # Domain models (future ORM)
│   │   ├── schemas/        # Pydantic request/response schemas
│   │   ├── services/       # Placeholder service interfaces
│   │   ├── agents/         # Future LangGraph agent definitions
│   │   ├── security/       # Path traversal, upload validation, sanitization
│   │   └── utils/          # Shared helpers
│   ├── tests/              # Pytest test suite
│   └── requirements.txt
├── docs/
│   ├── ARCHITECTURE.md     # System architecture & module responsibilities
│   └── DEVELOPMENT.md      # Local development & conventions
├── .env.example            # Environment variable template
├── .gitignore
└── README.md
```

## Getting Started

### 1. Environment Configuration

Copy `.env.example` to `.env` at the repository root (or configure environment variables directly):

```bash
cp .env.example .env
```

### 2. Backend Setup & Startup

```bash
cd backend
python -m venv .venv
# On Windows:
.venv\Scripts\activate
# On macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Verify the backend health endpoint at `http://127.0.0.1:8000/api/v1/health` or view interactive API docs at `http://127.0.0.1:8000/docs`.

### 3. Frontend Setup & Startup

```bash
cd frontend
npm install
npm run dev
```

The dashboard will be available at `http://localhost:5173`.

## Current Implementation Status

**Milestone 03.1 (External Vulnerability Intelligence Integration)** is implemented:
- **OSV.dev** and **NIST NVD CVE v2.0** clients with bounded retries, rate-limit handling, and DB-backed TTL caching.
- Intelligence enrichment endpoints (`/api/v1/intelligence/enrich/{scan_id}`, `/findings/{finding_id}`, `/providers`, `/summary/{scan_id}`).
- Scan Details UI with **Enrich Findings** action and External Intelligence panel (CVSS, CWE, fixed versions, advisory links).

**Milestone 03 (Security Intelligence & Vulnerability Scanning Engine)** is implemented:
- Multi-engine scanner adapters: **Semgrep** (SAST), **Gitleaks** (secret detection with redaction), **Trivy** (dependency & misconfiguration), and opt-in **OWASP ZAP** (DAST with explicit authorization).
- Asynchronous scan orchestrator supporting `queued`, `running`, `partially_completed`, `completed`, `failed`, and `cancelled` states.
- Unified Finding Schema, deterministic deduplication, deterministic Risk Summary Engine, and downloadable JSON security reports.
- Findings Explorer UI (`/scans/:scanId`) with severity/scanner/search filters.
- Secure ZIP archive upload (`POST /api/v1/projects/upload`) with SHA-256 hashing, ZIP Slip / path traversal prevention, symlink rejection, and ZIP bomb / file count / depth limits.
- Deterministic Repository Intelligence Engine detecting languages, frameworks, dependency manifests, application components, API routes, configuration files, and directory trees.
- SQLite-backed SQLAlchemy persistence (`sentrix.db`, PostgreSQL-compatible).
- Interactive drag-and-drop upload UI and Project Details Intelligence Dashboard (`/projects/:projectId`).

### API Endpoints
- `GET /api/v1/health` — Service health check
- `POST /api/v1/projects/upload` — Upload ZIP archive for safe ingestion & analysis
- `GET /api/v1/projects` — List imported projects
- `GET /api/v1/projects/{project_id}` — Get project details & intelligence profile
- `GET /api/v1/projects/{project_id}/structure` — Get structured repository file tree
- `DELETE /api/v1/projects/{project_id}` — Delete project metadata

## Future Development Roadmap

- **Milestone 1:** PostgreSQL + SQLAlchemy integration for persistent projects and scan records.
- **Milestone 2:** Safe ZIP/Git repository ingestion into isolated staging directories.
- **Milestone 3:** LangGraph multi-agent orchestration (Architecture Mapper, Static/Config Auditor, Validator).
- **Milestone 4:** Dockerized sandboxed execution for controlled vulnerability validation.
- **Milestone 5:** Automated patch generation, verification, and PDF/Markdown security report export.
