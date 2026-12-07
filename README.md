# PHISHGUARD_chiri_miniproject

PHISHGUARD is a decision-support application for reviewing suspicious URLs, messages, and screenshots. It combines passive deterministic checks with optional Groq text interpretation and Gemini screenshot interpretation. Results are provisional indicators, not calibrated threat probabilities or guarantees of safety.

## Project layout

- `backend/` — FastAPI API, Supabase session/CSRF integration, user-scoped report history, deterministic scanners, and optional AI provider adapters.
- `frontend/` — React, TypeScript, and Vite application.

## Local development

1. Configure backend-only settings in `backend/.env` using `backend/.env.example` as a reference. Keep all Supabase and AI provider keys out of frontend environment files and source control.
2. From `backend/`, install the backend and start the API:

   ```powershell
   python -m pip install -e ".[test]"
   uvicorn app.main:app --reload --host 127.0.0.1 --port 8000 --no-access-log
   ```

3. In another terminal, start the frontend:

   ```powershell
   cd frontend
   npm install
   npm run dev
   ```

The Vite development server proxies `/api` and `/health` to the local backend.

## Verification

From `backend/`:

```powershell
python -m unittest discover -s tests -v
python -m compileall -q app tests
```

From `frontend/`:

```powershell
npm run build
```

## Privacy and analysis limits

PHISHGUARD does not fetch submitted URLs or open decoded QR values. Screenshot uploads are transient. OCR text and QR values are returned to the review UI but are not saved in PHISHGUARD history. URL/message inputs may be sent to Groq when configured; screenshot images may be sent to Google Gemini when configured. Review the providers' current data-use terms before sending sensitive content. Saved history contains sanitized summaries only.

Insufficient or conflicting evidence produces an inconclusive result with no numeric score. Numeric scores and risk bands are deterministic provisional heuristics, not calibrated probabilities. No result establishes that a destination or message is safe.
