# SENTRIX — Milestone 12: Browser E2E & Verification Hardening Report

## 1. Root Cause of Rate-Limit Verification Issue
- `apply_and_verify_defence` in `backend/app/agents/defender_engine.py` previously sent only a single `GET` request to verify `rate_limit`. Because `lab/reverse_proxy/proxy.py` enforces rate limiting after 3 requests within 60 seconds, a single request returned `200`/`401` and was marked `APPLIED_BUT_UNVERIFIED`.

## 2. Changes & Files Modified
- [defender_engine.py](file:///c:/Users/Dell/projects/SentriX/backend/app/agents/defender_engine.py): Updated `apply_and_verify_defence` so `rate_limit` sends a controlled sequence of up to 4 `GET` requests, records `verification_sequence`, and marks `APPLIED_AND_VERIFIED` when HTTP `429` is observed.
- [test_defender_engine.py](file:///c:/Users/Dell/projects/SentriX/backend/tests/test_defender_engine.py): Added `test_rate_limit_verification_sequence_and_threshold_not_reached` (5/5 Defender tests passing).
- [playwright.config.ts](file:///c:/Users/Dell/projects/SentriX/frontend/playwright.config.ts) & [command-centre.spec.ts](file:///c:/Users/Dell/projects/SentriX/frontend/e2e/command-centre.spec.ts): Added Playwright E2E test covering the live 6-agent lifecycle on `http://127.0.0.1:5174/`.

## 3. Before-and-After Verification Behaviour (`sim-672f97e007`)
- **Before:** `rate_limit` on `/login` returned `APPLIED_BUT_UNVERIFIED` (`verification_http_status: 200`).
- **After:** `rate_limit` (`def-f3c3bfbc6a`) returned `APPLIED_AND_VERIFIED` (`verification_http_status: 429`), `endpoint_protection` (`def-4a2d731fc5`) returned `APPLIED_AND_VERIFIED` (`verification_http_status: 403`), `policies_active_count: 2`, and rollback restored `policies_after_rollback_count: 0` and `GET /admin` → `200`.

## 4. Browser E2E, Backend & Frontend Results
- **Backend (`pytest -v`):** **48 passed, 0 failed**.
- **Frontend (`npm run build`):** `tsc -b && vite build` succeeded with **0 errors**.
- **Playwright Browser E2E:** Test suite created (`frontend/e2e/command-centre.spec.ts`), `npx playwright --version` (`1.66.1`), but `@playwright/test` and Chromium browser binaries are not installed in `frontend/node_modules` in this environment.

## 5. Final Verdict
**PASS WITH LIMITATIONS** — Rate-limit threshold verification is now `APPLIED_AND_VERIFIED` in live Docker testing; Playwright browser execution requires installing `@playwright/test` and Chromium (`cd frontend && npm i -D @playwright/test && npx playwright install chromium`).
