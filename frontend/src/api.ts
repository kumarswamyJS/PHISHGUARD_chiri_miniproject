export class ApiError extends Error {
  status?: number;
  code?: string;
  retryable: boolean;
  requestId?: string;

  constructor(message: string, options: { status?: number; code?: string; retryable?: boolean; requestId?: string } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = options.status;
    this.code = options.code;
    this.retryable = options.retryable ?? false;
    this.requestId = options.requestId;
  }
}

export type ApiRequestInit = RequestInit & { timeoutMs?: number };
const csrfName = "phishguard_csrf";
const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

function csrfValue(): string {
  const part = document.cookie.split("; ").find((item) => item.startsWith(csrfName + "="));
  if (!part) return "";
  try { return decodeURIComponent(part.slice(csrfName.length + 1)); }
  catch { return ""; }
}

export async function api<T>(path: string, init: ApiRequestInit = {}): Promise<T> {
  const { timeoutMs = 120_000, ...requestInit } = init;
  const headers = new Headers(requestInit.headers);
  const bodyIsForm = typeof FormData !== "undefined" && requestInit.body instanceof FormData;
  if (requestInit.body && !bodyIsForm && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const token = csrfValue();
  if (token && requestInit.method && requestInit.method.toUpperCase() !== "GET") {
    headers.set("X-CSRF-Token", token);
  }

  const controller = new AbortController();
  let timedOut = false;
  const callerSignal = requestInit.signal;
  const abortFromCaller = () => controller.abort();
  if (callerSignal?.aborted) controller.abort();
  else callerSignal?.addEventListener("abort", abortFromCaller, { once: true });
  const timeout = window.setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);

  try {
    const response = await fetch(`${apiBaseUrl}${path}`, {
      ...requestInit,
      headers,
      credentials: "include",
      signal: controller.signal,
    });
    const payload = await response.json().catch(() => ({})) as {
      detail?: unknown; message?: unknown; code?: unknown; retryable?: unknown; request_id?: unknown;
    };
    if (!response.ok) {
      const message = typeof payload.detail === "string" ? payload.detail
        : typeof payload.message === "string" ? payload.message
        : "Request failed. Please try again.";
      throw new ApiError(message, {
        status: response.status,
        code: typeof payload.code === "string" ? payload.code : undefined,
        retryable: payload.retryable === true,
        requestId: typeof payload.request_id === "string" ? payload.request_id : undefined,
      });
    }
    return payload as T;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (timedOut) {
      throw new ApiError("The request took too long. You can retry it; PHISHGUARD did not assign a guessed result.", {
        code: "client_timeout", retryable: true,
      });
    }
    if (error instanceof Error && error.name === "AbortError") throw error;
    if (error instanceof TypeError) {
      throw new ApiError("Could not reach PHISHGUARD. Check your connection and try again.", {
        code: "network_error", retryable: true,
      });
    }
    throw error;
  } finally {
    window.clearTimeout(timeout);
    callerSignal?.removeEventListener("abort", abortFromCaller);
  }
}

export type RiskLevel = "low" | "guarded" | "medium" | "high" | "critical" | "inconclusive" | "needs_review";
export type AnalysisType = "url" | "message" | "screenshot";
export type EvidenceFinding = {
  category: string;
  description: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  source: "url_scanner" | "message_scanner" | "embedded_url_scanner" | "groq_interpretation" | "gemini_interpretation" | "screenshot_ocr_scanner" | "screenshot_qr_scanner";
  observed_value?: string | null;
  provenance?: "deterministic_scanner" | "ai_candidate";
  verification_status: "observed" | "unverified" | "not_available" | "conflicting";
  points: number;
};
export type Confidence = {
  level: "low" | "moderate" | "high";
  rationale: string;
  notes?: string[];
};
export type ScoringMetadata = {
  ruleset_version: string;
  scorer_version: string;
  method: string;
  calibration_status: "uncalibrated_heuristic";
  score_cap: number;
  band_thresholds: Record<string, number>;
  scored_categories: string[];
  excluded_finding_count: number;
  duplicate_category_count: number;
  conflicting_categories: string[];
  inconclusive_reason: string | null;
};
export type Analysis = {
  analysis_id: string;
  type: AnalysisType;
  classification: string;
  risk_level: RiskLevel;
  model_version?: string;
  model_id?: string | null;
  model_revision?: string | null;
  model_findings?: {
    label: string;
    notice: string;
    summary?: string;
    evidence?: string[];
    recommended_action?: string;
  };
  suspicious_link_strings?: string[];
  extracted_text?: string | null;
  decoded_qr_contents?: string[] | null;
  notice?: string | null;
  created_at: number;
  schema_version?: number;
  risk_score?: number | null;
  threats_found?: string[];
  red_flags?: string[];
  evidence?: EvidenceFinding[];
  confidence?: Confidence;
  scoring_metadata?: ScoringMetadata | null;
  limitations?: string[];
  scanner_metadata?: Record<string, string | number | boolean>;
};
export type User = { id: string; email: string; created_at: number };
export type HistoryItem = {
  id: string;
  analysis_type: AnalysisType;
  classification: string;
  risk_level: RiskLevel;
  model_version: string;
  summary: { top_features?: string[]; tactics_detected?: string[] };
  created_at: number;
};
