# SENTRIX Architecture Overview

## 1. Design Philosophy

SENTRIX is designed as a modular, security-first monorepo. The frontend and backend are independently maintainable and communicate exclusively over a typed HTTP/JSON API (`/api/v1`).

Because SENTRIX analyses untrusted, AI-generated codebases, **strict isolation** between uploaded project data and SENTRIX's own execution environment is a core architectural invariant.

## 2. Backend Modules (`backend/app/`)

| Module | Responsibility |
| :--- | :--- |
| `api/routes/` | FastAPI route handlers (`health.py`, `projects.py`, `scans.py`). Kept thin; delegates business logic to `services/`. |
| `core/` | Centralized Pydantic `Settings`, structured JSON-safe logging (with secret redaction), and global exception handlers. |
| `schemas/` | Pydantic v2 request/response models enforcing strict input/output contracts. |
| `services/` | Business logic and placeholder interfaces (`repository_analysis.py`, `vulnerability_scanner.py`, `agent_orchestrator.py`, `report_generator.py`). |
| `security/` | Defensive primitives: path traversal prevention (`safe_resolve_path`), upload validation (`validate_archive_upload`), and filename sanitization. |
| `agents/` | Reserved for future LangGraph multi-agent definitions. |
| `models/` | Reserved for future SQLAlchemy/PostgreSQL ORM models. |

## 3. Frontend Modules (`frontend/src/`)

| Module | Responsibility |
| :--- | :--- |
| `components/layout/` | Application shell: `Sidebar`, `Header` (with live backend status indicator), and `MainLayout`. |
| `components/common/` | Reusable UI primitives: `Card`, `Badge`, `StatCard`, `StatusIndicator`. |
| `components/dashboard/` | Domain-specific widgets: `SecurityPosture`, `RecentActivity`, `RecentProjects`. |
| `pages/` | Top-level route views: `OverviewPage`, `ProjectsPage`, `ScansPage`, `SettingsPage`. |
| `services/` | Typed `apiClient` and domain service functions communicating with `/api/v1`. |
| `hooks/` | React hooks for state and API polling (e.g., `useBackendHealth`). |
| `types/` | Shared TypeScript interfaces mirroring backend Pydantic schemas. |

## 4. Security Boundaries

1. **Untrusted Data:** Uploaded ZIP archives and cloned repositories are treated as untrusted data. No uploaded code is ever executed on the host, and no dependencies are installed.
2. **ZIP Extraction Guards:** `zip_extractor.py` enforces path traversal / ZIP Slip prevention, symlink rejection, maximum extracted size (`MAX_EXTRACTED_SIZE_MB`), maximum file count (`MAX_FILE_COUNT`), and maximum directory depth (`MAX_DIRECTORY_DEPTH`).
3. **Sensitive File Redaction:** `.env`, `.pem`, `.key`, and credential files are inventoried by path only; their contents are never read or exposed.
4. **No Frontend Secrets:** API keys, database credentials, and LLM tokens are strictly confined to backend environment variables.
