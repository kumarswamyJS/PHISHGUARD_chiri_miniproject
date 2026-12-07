# PHISHGUARD backend skeleton

The backend has the Stage 2 FastAPI/operations skeleton, Stage 3 Supabase Auth/session/CSRF and report-history layer, Stage 4 deterministic URL and message analysis, Stage 5 optional provider adapters/evidence correlation, and Stage 6 screenshot scan/review flow.

## Local development

Use Python 3.11 or newer. From this directory, install the project and test extra in your own environment, then copy `.env.example` to `.env` and run:

```powershell
python -m pip install -e ".[test]"
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000 --no-access-log
```

The frontend's existing Vite configuration proxies `/api` and `/health` to `http://127.0.0.1:8000`. API routes are rooted at `/api/v1`. `/ready` is also available directly at the backend origin; it is not currently proxied by Vite.

Run tests from `backend/`:

```powershell
python -m unittest discover -s tests -v
```

## Operational endpoints

- `GET /health` is a lightweight liveness response and does not contact providers or databases. It is the Render health-check path.
- `GET /ready` reports whether the process is ready and names integrations that have not yet been configured. It does not perform external connection checks or return configuration values.
- `GET /api/v1/` confirms the versioned router is mounted.

All API errors use `detail`, `code`, `request_id`, and `retryable`. Unexpected exceptions return a generic message. Request bodies, query strings, headers, cookies, submitted URLs/text, image bytes, OCR/QR content, prompts, and provider outputs must not be logged.

## Configuration and deployment

Configuration is loaded from environment variables and an optional `.env` file. See `.env.example`. Values containing secrets must only be set in local ignored `.env` files or deployment secret settings. The repository-root `render.yaml` is the deployment Blueprint; the legacy `backend/render.yaml` is retained for reference. The API uses a liveness health check. Free instances sleep when idle, have ephemeral filesystems, and cannot use outbound SMTP ports 25, 465, or 587. Do not use local files for durable data.

## Stage 3 Auth and database setup

Apply `migrations/001_initial_schema.sql` to the Supabase project before using history endpoints. Set `SUPABASE_URL` and `SUPABASE_PUBLISHABLE_KEY` on the backend. `SUPABASE_SECRET_KEY` is reserved for future server-only administrative operations and is not used for normal auth or report queries. Report requests use the caller's Supabase JWT plus a `user_id` filter; PostgreSQL RLS is an additional ownership barrier. A secret/service key bypasses RLS, so never use it for ordinary user-scoped reads or writes.

The session adapter stores the Supabase access and refresh tokens in separate `HttpOnly` cookies. Configure `SESSION_COOKIE_SECURE=true` on HTTPS deployments and set the same-site cookie policy/domain to match the production routing plan. The non-HttpOnly `phishguard_csrf` cookie is intentionally readable by the frontend; mutating requests must echo it in `X-CSRF-Token`. The unauthenticated `GET /api/v1/me` response seeds this CSRF cookie while returning 401, matching the frontend's startup request. Login, registration, recovery, reset, logout, and history deletion require the double-submit CSRF check.

Registration may require email confirmation depending on Supabase Auth settings. If confirmation is required, this backend returns a clear confirmation-required response and issues no session. The current React frontend does not implement Supabase's default confirmation-code callback, and its reset page expects `email` plus a `token` query parameter. For a demo, configure Supabase Auth auto-confirm only if that tradeoff is acceptable. For production, the email templates and callback flow must be aligned with the existing reset contract (for example, a recovery template that sends `email` and `token_hash` as the frontend's `token` parameter) and signup confirmation needs a callback implementation. `AUTH_REDIRECT_URL` alone does not perform that exchange. Recovery errors for unknown accounts are made generic; provider availability/configuration failures remain service errors.

`analysis_reports` stores structured report fields, summary, timestamps, and expiry metadata only. It has no raw-input columns. The report schema rejects common raw-content keys in `report_data`; generated summaries/evidence use fixed safe descriptions. Expired reports are hidden by history queries; a scheduled purge is still needed to physically delete expired rows. History deletion physically deletes the owned row. The migration uses `ON DELETE CASCADE` for user deletion. There is no screenshot storage bucket.

The current history delete API returns 204 when a row is deleted and 404 when no owned row matches. The frontend tolerates an empty 204 response.

## Stage 4 deterministic analysis

`POST /api/v1/analyze/url` parses and inspects URL structure only; it never fetches the target or follows redirects. `POST /api/v1/analyze/message` inspects pasted text and embedded links with deterministic heuristics. Both routes require the existing authenticated session and CSRF token, return the frontend-compatible `Analysis` fields plus structured evidence and limitations, and save a sanitized `ReportRecord` using the session user ID/JWT. If Supabase report storage is unavailable, the endpoint returns a generic service error and does not claim the report was saved.

Scores and bands are provisional indicators, not probabilities. No detected warning signs produces an inconclusive result rather than a safe verdict. Deterministic rules cannot confirm maliciousness, sender authenticity, live site behavior, redirects, certificate status, or reputation. Email authentication results are not verified from pasted header text. Evidence and summaries use generic descriptions; submitted URL/message content and embedded link strings are not returned or persisted. Screenshot scan/text endpoints are authenticated and follow the Stage 6 two-step flow.

For production, place the static frontend and API behind a same-site custom domain/reverse proxy where feasible. The dev proxy does not configure production routing. If using separate origins, configure exact credentialed CORS origins, secure cookie attributes, CSRF checks, and trusted hosts before enabling auth.

## Stage 5 provider adapters and evidence policy

Groq is an optional text interpreter for URL and message analysis. Set `GROQ_API_KEY` and `GROQ_MODEL_TEXT`; `GROQ_MODEL_TEXT_FALLBACK` is an optional second model. Gemini's vision adapter is prepared for Stage 6 and accepts image bytes in memory; configure `GEMINI_API_KEY`, `GEMINI_MODEL_VISION`, and optionally `GEMINI_MODEL_VISION_FALLBACK`. These keys and model IDs are backend-only and must never be placed in frontend environment variables.

`AI_CONNECT_TIMEOUT_SECONDS`, `AI_READ_TIMEOUT_SECONDS`, `AI_MAX_RETRIES` (0–5 retries after the first attempt), and `AI_MAX_OUTPUT_TOKENS` bound provider calls. Timeouts and transient server failures receive bounded retries; HTTP 429 is classified and retried only within that bound. A configured fallback model is tried after the primary model fails. Missing configuration, rate limits, provider failures, malformed output, or unsupported candidate claims result in safe deterministic-only behavior and a generic limitation. The request path never logs provider prompts, responses, or raw inputs.

Deterministic scanner findings are the only basis for numeric risk scores. Groq output must match a strict JSON shape and cite a category already found by the scanner. Candidate prose is discarded; accepted matches become fixed, unverified, zero-point annotations. AI cannot add evidence, increase severity, set a score, or turn an inconclusive result into a safe verdict. URL checks remain passive and never fetch submitted destinations.

When a user submits text for analysis, that content is sent to Groq if configured. Groq's current documentation says inference customer data is not retained by default, with limited exceptions for reliability and abuse investigations; review organization data controls and terms before enabling it for real user content ([Groq data controls](https://console.groq.com/docs/your-data)). Gemini image bytes will likewise be sent to Google when Stage 6 enables vision. Google's current Gemini API pricing page says free-tier content may be used to improve products, while paid-tier content is not; review the current terms and choose the appropriate billing/data-processing arrangement before sending sensitive images ([Gemini API data-use tiers](https://ai.google.dev/gemini-api/docs/pricing)). PHISHGUARD itself does not persist or log raw submissions, provider prompts, or provider responses.

## Stage 6 follow-up

`POST /api/v1/analyze/screenshot/scan` accepts multipart field `file` and preserves the React review flow by returning `extracted_text` and `decoded_qr_contents` in the immediate response. The endpoint validates the declared MIME against PNG/JPEG/WEBP magic bytes, performs complete image decoding, rejects animated images and dimensions above 16 megapixels/10,000 pixels per side, and enforces `MAX_UPLOAD_BYTES` (8 MiB by default). The multipart upload is closed in a `finally` block. PHISHGUARD writes no image file; OCR and QR processing happen in memory, and scanner findings contain only generic descriptions.

OCR and QR decoders are optional extras: install `.[screenshot]` to add `pytesseract` and `pyzbar`. OCR also requires the Tesseract executable; pyzbar requires the native zbar library. Without them, scanning continues with explicit limitations and an inconclusive result when evidence is insufficient. Extraction is bounded to `MAX_TEXT_CHARS`, ten QR payloads, 4,096 characters per QR value, and a 2,600-pixel maximum processing edge. QR strings are returned to the user for review but are never opened, fetched, or executed. Gemini receives the image only when configured; its candidate categories must correlate with deterministic OCR/QR findings, and its prose is discarded.

`POST /api/v1/analyze/screenshot` accepts JSON `{ "text": "..." }` for the user-reviewed/edited OCR text. It applies the existing deterministic message scanner (including passive embedded URL checks), returns `type: "screenshot"`, and creates a separate sanitized history report. Neither screenshot endpoint persists raw image bytes, extracted text, QR values, user-reviewed text, or provider content. Both endpoints require the existing session and CSRF token. Provider failure or absent optional extraction tools leaves a safe deterministic-only/inconclusive result.

## Stage 7 scoring and unified reports

All URL, message, screenshot-scan, and reviewed-screenshot reports use one versioned deterministic scoring path. Each observed, score-bearing scanner category contributes its configured scanner point value once (the highest value wins for duplicate categories); totals are capped at 100. AI candidate annotations, unverified/not-available findings, informational zero-point findings, and provider metadata do not add points. A finding marked `conflicting` forces a null score and `inconclusive` result.

`RISK_RULESET_VERSION` identifies the point-rule revision (`evidence-points-v1` by default). `RISK_BAND_GUARDED_MIN`, `RISK_BAND_MEDIUM_MIN`, `RISK_BAND_HIGH_MIN`, and `RISK_BAND_CRITICAL_MIN` configure the band lower bounds; defaults are 20, 40, 60, and 80. The values must increase strictly. Scores below the first threshold are `low`; the configured lower bounds start the `guarded`, `medium`, `high`, and `critical` bands. The default bands therefore match 0–19, 20–39, 40–59, 60–79, and 80–100.

These point values and bands are provisional heuristics, not calibrated threat probabilities. No empirical outcome dataset is currently applied. Confidence describes evidence breadth only and is capped at `moderate`. Reports expose `scoring_metadata` with ruleset/scorer versions, method, thresholds, scored categories, excluded/duplicate counts, calibration status, and an inconclusive reason. The additive `schema_version` is 2; existing UI fields and Unix-second `created_at` remain present. Each evidence item carries a source, deterministic-vs-AI provenance, and verification status. Existing model candidate prose is discarded before reporting.

A report is `inconclusive`, with `risk_score: null`, when no verified positive-point scanner evidence remains or when deterministic evidence is explicitly marked conflicting. This state is not a safe verdict. The same semantics apply to every analysis type, including QR-link presence by itself, which is informational and does not produce a numeric score. `ReportRecord` persists the unified sanitized report and scoring metadata, while excluding raw input fields and screenshot-only OCR/QR response fields.

## Stage 8 readiness

The existing `/api/v1` paths, response field names, credentialed cookie requests, and CSRF contract remain unchanged. Stage 8 can exercise the frontend end to end and align loading, error, and inconclusive-result UX with the unified reports. Never expose the Supabase secret key or model API keys to the browser.

## Stage 9 deployment and operations

The repository-root `render.yaml` defines the `phishguard-chiri-miniproject-api` Free FastAPI web service. The React frontend is hosted separately on Vercel. The API service uses `/health` as Render's liveness check. `/ready` is a separate configuration-readiness endpoint: in production it returns 503 if required Supabase URL/publishable-key configuration is absent; AI providers are optional. It uses `configured_unverified` to avoid claiming a live connection and never emits configuration values. It does not probe Supabase or provider health. Use an external monitor or authenticated smoke checks for dependency reachability; do not point Render's restart-triggering liveness check at an optional provider.

### Routing and cookies

`frontend/vercel.json` rewrites `/api/*` to the Render API while keeping the browser URL on the Vercel frontend origin. The browser therefore stores the API's host-only cookies on the frontend's Vercel origin, where the readable CSRF cookie is available to the existing frontend code. Leave `SESSION_COOKIE_DOMAIN` and `APP_ORIGINS` blank/unset, use `SESSION_COOKIE_SECURE=true` and `SESSION_COOKIE_SAMESITE=lax`, and allow the Render API hostname in `TRUSTED_HOSTS`. Do not set `VITE_API_BASE_URL`; the frontend must call relative `/api/v1/...` paths so Vercel can proxy them. The Vercel rewrite sends API traffic to `https://phishguard-chiri-miniproject-api.onrender.com`; if Render assigns a different hostname, update that destination and redeploy Vercel.

Connect the GitHub repo to Vercel with **Root Directory** `frontend`, build command `npm ci && npm run build`, and output directory `dist`. `frontend/vercel.json` is read from that project root. Vercel proxies API calls, so the browser uses one origin and does not need cross-origin CORS configuration. API responses are marked `Cache-Control: no-store` to avoid caching user-specific responses.

### Deploying Render API and Vercel frontend

1. Push the repository to GitHub. In Render, choose **New + → Blueprint**, select this repository and `main`, then apply the root `render.yaml`. This Blueprint creates only the API. Provide `SUPABASE_URL` and `SUPABASE_PUBLISHABLE_KEY`; provider keys are optional. `TRUSTED_HOSTS` is set to the default API hostname. Confirm the service's actual hostname matches the Vercel rewrite destination; if not, edit `frontend/vercel.json` and push a new deployment.
2. In Vercel, import the same repository and `main` branch. Set **Root Directory** to `frontend`, framework preset to Vite, install command to `npm ci`, build command to `npm run build`, and output directory to `dist`. The Vercel config and SPA/API rewrites are in that directory. Do not set `VITE_API_BASE_URL`; it must stay blank so API requests use same-origin `/api/...` URLs.
3. In Render, keep `SESSION_COOKIE_SECURE=true`, `SESSION_COOKIE_SAMESITE=lax`, and leave `SESSION_COOKIE_DOMAIN` unset/blank. Leave `APP_ORIGINS` blank because browser API calls go to Vercel and Vercel proxies them. If either variable was set manually from an earlier deployment, clear it and redeploy the API.
4. Test the Render API's `/health`, then open the Vercel site and check `/api/v1/me`. Signed-out `/me` should return 401 and set `phishguard_csrf` on the Vercel site. In browser developer tools, confirm that the cookie is readable by the frontend and that a mutating request sends `X-CSRF-Token`; do not copy or log cookie values. Test login and history with a test account.

The Vite development proxy remains `/api` and `/health` to localhost. `VITE_API_BASE_URL` is a public build-time URL only; it must never contain credentials or keys. The frontend build-time variable is not a backend environment variable.

### Environment variable checklist

Set backend values only in Render's **phishguard-chiri-miniproject-api** service environment. Values marked “required” are necessary for the stated production feature; defaults and optional features are identified explicitly. `SUPABASE_SECRET_KEY` is not used by ordinary auth/history flows and should normally remain unset. Render's `sync: false` entries are entered in the Render dashboard during setup; do not put their values into `render.yaml`.

| Variable(s) | Scope | Requirement | Production notes |
|---|---|---|---|
| `APP_ENV`, `APP_NAME`, `API_PREFIX`, `LOG_LEVEL`, `LOG_FORMAT` | Backend | Required operational settings (defaults shown in `render.yaml`) | Use `production`, `/api/v1`, `INFO`, and `json`; don't enable body/debug logging. |
| `APP_ORIGINS` | Backend | Optional | Leave unset when Vercel proxies same-origin `/api` requests. If enabling direct browser-to-API calls, set exact allowed origins. |
| `TRUSTED_HOSTS` | Backend | Required | API hostnames only, comma-separated and without scheme; the Blueprint sets the default Render API hostname. |
| `REQUEST_TIMEOUT_SECONDS`, `MAX_UPLOAD_BYTES`, `MAX_TEXT_CHARS` | Backend | Optional overrides; defaults 30s, 8 MiB, 20,000 chars | Keep limits bounded; coordinate frontend timeout with cold starts. |
| `RATE_LIMIT_REQUESTS`, `RATE_LIMIT_WINDOW_SECONDS`, `RATE_LIMIT_ANALYSIS_REQUESTS`, `RATE_LIMIT_ANALYSIS_WINDOW_SECONDS` | Backend | Optional overrides; defaults 60/60s and 10/3600s | Current in-process limits reset on cold starts and are not a distributed quota control. |
| `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY` | Backend only | Required for auth/history | Use project URL and publishable/anon client key. Never place server credentials in Vite variables. |
| `SUPABASE_SECRET_KEY` | Backend only | Optional; unused for normal flows | Keep unset unless a documented server-admin operation is later added; it bypasses RLS. |
| `SUPABASE_CONNECT_TIMEOUT_SECONDS`, `SUPABASE_READ_TIMEOUT_SECONDS` | Backend | Optional; defaults 5s/15s | Bound outbound Supabase calls. |
| `SESSION_COOKIE_NAME`, `SESSION_REFRESH_COOKIE_NAME`, `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_SAMESITE`, `SESSION_COOKIE_DOMAIN`, `CSRF_COOKIE_NAME`, `CSRF_HEADER_NAME`, `SESSION_REFRESH_MAX_AGE_SECONDS` | Backend | Required production policy (names/defaults in `render.yaml`) | HTTPS requires Secure; Vercel proxy uses `lax` and leaves cookie domain blank. Preserve `phishguard_csrf` and `X-CSRF-Token`. |
| `AUTH_REDIRECT_URL` | Backend | Required for custom auth email links; otherwise optional | Configure Supabase redirect allow-list and this value to the frontend reset/callback route. The current reset UI expects `email` and `token`; make recovery template pass a compatible token value. Signup confirmation needs a callback exchange not currently implemented; enable auto-confirm only for a deliberate demo policy. |
| `REPORT_RETENTION_DAYS` | Backend | Optional; default 90 | Expiry hides history rows; configure a scheduled SQL purge for physical deletion. |
| `GROQ_API_KEY`, `GROQ_MODEL_TEXT` | Backend only | Optional feature; both needed for text AI | Missing config degrades to deterministic-only analysis. Choose model according to current Groq availability, rate limits, and data terms. |
| `GROQ_MODEL_TEXT_FALLBACK` | Backend only | Optional | Fallback model after bounded primary failure. |
| `GEMINI_API_KEY`, `GEMINI_MODEL_VISION` | Backend only | Optional feature; both needed for vision | Screenshot image is sent to Google when enabled. Review current free-tier data use before enabling sensitive uploads. |
| `GEMINI_MODEL_VISION_FALLBACK` | Backend only | Optional | Fallback model after bounded primary failure. |
| `AI_CONNECT_TIMEOUT_SECONDS`, `AI_READ_TIMEOUT_SECONDS`, `AI_MAX_RETRIES`, `AI_MAX_OUTPUT_TOKENS` | Backend | Optional; defaults 5s, 45s, 1 retry, 1024 tokens | Keep bounded; provider failures/rate limits must degrade without false “safe” results. |
| `RISK_RULESET_VERSION`, `RISK_BAND_GUARDED_MIN`, `RISK_BAND_MEDIUM_MIN`, `RISK_BAND_HIGH_MIN`, `RISK_BAND_CRITICAL_MIN` | Backend | Optional; provisional defaults in `.env.example` | Thresholds strictly increase. Scores are uncalibrated heuristics; inconclusive has a null score. |
| `VITE_API_BASE_URL` | Frontend build-time only | Leave unset/blank for Vercel proxy | Frontend requests use relative paths, which `vercel.json` rewrites to the Render API. |

The complete supported defaults are listed in `backend/.env.example`; frontend build-time configuration is listed in `frontend/.env.example`. No `.env` file is deployed or committed.

### Render Free and Supabase setup

Free web instances can sleep after inactivity and have cold starts. Browser/API timeouts and user-facing retry affordances should account for wake-up delay; the first request may be slow. The filesystem is ephemeral and no persistent disk is configured: do not use local files for database, sessions, uploads, or durable logs. Render Free blocks outbound SMTP on ports 25, 465, and 587; Supabase Auth handles its own email delivery, subject to its current quotas and production email configuration. For reliable production email, configure a supported custom SMTP provider through Supabase rather than sending mail from this service.

Before accepting users, create/configure the Supabase project, run `backend/migrations/001_initial_schema.sql` in its SQL editor or migration pipeline, and verify RLS is enabled and policies restrict profile/report rows to `auth.uid()`. The API uses the caller's JWT for user-owned rows; do not replace this with the secret key. Set Supabase Site URL and allowed redirect URLs to the deployed frontend reset/callback URLs. Confirm whether signup confirmation is enabled and align templates as described above. Configure a scheduled database purge for expired `analysis_reports`; API filtering alone is not physical retention enforcement. Supabase free-tier quotas/pausing/backups and database availability can change; review the current plan limits and maintain independent backups before production data.

Groq and Gemini names, pricing, free quotas, retention/data-use policies, and rate limits may change. Check their current provider terms before enabling either integration. Groq receives submitted URL/message analysis inputs when configured; Gemini receives screenshot bytes when configured. PHISHGUARD does not persist or log these raw inputs, but provider processing remains an external disclosure.

### Deployment verification

After Render deploys, substitute the real service origins below. `/health` should return `200` with `{"status":"ok"}`. `/ready` returns configuration labels only; `configured_unverified` is not proof of connectivity. A production API should report Supabase as configured. The unauthenticated `/api/v1/me` intentionally returns `401` and seeds `phishguard_csrf`; inspect only cookie names/attributes, never print cookie values. Then validate a real signup/login and history round trip in a test account, plus recovery-email redirect, from the frontend origin.

```powershell
$api = "https://api.example.com"
Invoke-RestMethod "$api/health"
Invoke-WebRequest "$api/ready" | Select-Object StatusCode, Content
Invoke-WebRequest "$api/api/v1/me" -SessionVariable pgSession | Select-Object StatusCode
$pgSession.Cookies.GetCookies([uri]$api) | ForEach-Object { "$($_.Name): Secure=$($_.Secure); HttpOnly=$($_.HttpOnly); SameSite=$($_.SameSite); Domain=$($_.Domain)" }
```

The expected `/api/v1/me` status is 401 when signed out; the response should set the CSRF cookie. For cross-origin browser testing, open the app at its exact configured origin and use developer tools' Network/Application panels to confirm credentialed requests and cookie scope without copying token values.
