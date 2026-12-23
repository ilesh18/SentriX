# SENTRIX Development Guide

## Prerequisites

- **Node.js** 20+ and **npm** 10+
- **Python** 3.11+

## Running Tests

### Backend
```bash
cd backend
pytest -v
```

### Frontend
```bash
cd frontend
npm run build
npm run lint
```

## Coding Conventions

- **TypeScript:** Strict mode enabled. Avoid `any`; define explicit interfaces in `src/types/`.
- **Python:** Type hints required on all functions and Pydantic schemas. Keep route handlers thin.
- **Security:** Never commit `.env` files, API keys, or sample credentials.
