# PHISHGUARD frontend

React, TypeScript, and Vite interface for PHISHGUARD.

## Run locally

1. Configure backend settings in `backend/.env` from `backend/.env.example`, then start FastAPI on `http://127.0.0.1:8000`.
2. In a second terminal:

   ```powershell
   cd frontend
   npm install
   npm run dev
   ```

3. Open `http://localhost:5173`.

Vite proxies `/api` and `/health` to the backend. Provider keys belong only in backend environment settings; never add them to frontend variables.

For production on Vercel, keep `VITE_API_BASE_URL` unset/blank. The checked-in `vercel.json` proxies relative `/api/*` requests to the Render API and keeps browser requests on the Vercel origin. This allows the existing readable CSRF cookie and `X-CSRF-Token` flow to work without a paid custom domain. Never put secrets in `VITE_*` variables.

## Analysis and privacy

- URL analysis is passive. Submitted URLs are never opened by PHISHGUARD.
- Message text may be sent to Groq for interpretation when the backend provider is configured.
- Screenshot bytes are validated and processed transiently by the backend. If configured, the image may also be sent to Google Gemini for visual interpretation. OCR text and decoded QR contents are shown to the user for review and are not stored in PHISHGUARD history.
- QR contents are displayed as plain text. PHISHGUARD does not open or execute them.
- PHISHGUARD saves sanitized summaries. Provider data-use terms may differ; review current terms before sending sensitive content.

Risk scores are provisional indicators, not calibrated probabilities. An inconclusive result means there was not enough verified evidence; it does not mean safe.
