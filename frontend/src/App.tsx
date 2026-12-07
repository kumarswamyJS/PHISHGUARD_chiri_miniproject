import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import {
  AlertTriangle, ArrowRight, CheckCircle2, ChevronRight, CircleHelp,
  Clock3, FileImage, FileText, Home, Link as LinkIcon, LoaderCircle, LogOut,
  Menu, MessageCircle, Shield, ShieldCheck, Sparkles, Upload, UserRound,
  X
} from "lucide-react";
import { Link, NavLink, Navigate, Outlet, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { api, ApiError, type Analysis, type HistoryItem, type RiskLevel, type User } from "./api";

const API_ERROR = "Analysis is temporarily unavailable because its model or service is not ready. Your input was not assigned a guessed result.";

function Brand({ light = false }: { light?: boolean }) {
  return <Link className={"brand" + (light ? " brand-light" : "")} to="/">
    <span className="brand-mark"><ShieldCheck size={23} strokeWidth={2.4} /></span>
    <span>PHISH<span className="brand-accent">GUARD</span></span>
  </Link>;
}

function Landing() {
  return <main className="landing">
    <header className="landing-nav">
      <Brand light />
      <nav aria-label="Main navigation">
        <a href="#features">Features</a><a href="#about">About</a><a href="#tips">Safety Tips</a>
      </nav>
      <div className="nav-actions"><Link className="btn btn-ghost light-outline" to="/login">Log in</Link><Link className="btn btn-orange" to="/register">Sign up</Link></div>
    </header>
    <section className="hero" id="about">
      <div className="hero-copy">
        <div className="eyebrow"><Shield size={15} /> CLEARER SIGNALS. SAFER CHOICES.</div>
        <h1>Stay safe online with <span>PHISHGUARD</span></h1>
        <p>Examine suspicious links and messages. See the warning signs and decide what to check next.</p>
        <div className="hero-actions"><Link className="btn btn-orange btn-large" to="/register">Get started <ArrowRight size={17} /></Link><a className="btn btn-ghost light-outline btn-large" href="#features">Explore features</a></div>
        <div className="hero-note"><ShieldCheck size={16} /> Cautious guidance, not a guarantee of safety.</div>
      </div>
      <div className="hero-art" aria-hidden="true">
        <div className="orbit orbit-one"></div><div className="orbit orbit-two"></div>
        <div className="monitor">
          <div className="monitor-top"><i></i><i></i><i></i><span>PHISHGUARD ANALYSIS</span></div>
          <div className="monitor-screen"><div className="shield-glow"><ShieldCheck size={78} /></div><div className="screen-lines"><b></b><b></b><b></b></div></div>
          <div className="monitor-base"></div>
        </div>
        <div className="float-tag tag-link"><LinkIcon size={18} /> Link check</div>
        <div className="float-tag tag-safe"><ShieldCheck size={18} /> Stay alert</div>
        <div className="float-tag tag-message"><MessageCircle size={18} /> Message scan</div>
      </div>
    </section>
    <section className="feature-strip" id="features">
      <Feature icon={<LinkIcon />} title="URL analysis" text="Review suspicious link signals without opening the link." />
      <Feature icon={<MessageCircle />} title="Message analysis" text="Inspect email, SMS, and chat for scam signals." />
      <Feature icon={<FileImage />} title="Screenshot text" text="Extract text, review it, then choose whether to analyze it." />
      <Feature icon={<ShieldCheck />} title="Practical guidance" text="Get cautious next steps in plain language." />
    </section>
    <section className="landing-bottom" id="tips">
      <div><span className="eyebrow dark-eyebrow">PAUSE. CHECK. VERIFY.</span><h2>A second look before you act.</h2><p>Use PHISHGUARD to understand warning signs, then verify unexpected requests through a trusted channel.</p></div>
      <Link className="btn btn-dark" to="/register">Create your account <ArrowRight size={16} /></Link>
    </section>
    <footer className="landing-footer"><Brand /><span>PHISHGUARD provides decision support, not a guarantee.</span><Link to="/login">Log in</Link></footer>
  </main>;
}

function Feature({ icon, title, text }: { icon: ReactNode; title: string; text: string }) {
  return <article className="feature-card"><span className="feature-icon">{icon}</span><div><h3>{title}</h3><p>{text}</p></div></article>;
}

function Protected({ user }: { user: User | null | undefined }) {
  if (user === undefined) return <div className="center-loader"><LoaderCircle className="spin" /> Loading your account…</div>;
  if (!user) return <Navigate to="/login" replace />;
  return <Outlet />;
}

function AppShell({ user, onLogout }: { user: User; onLogout: () => void }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();
  useEffect(() => setMobileOpen(false), [location.pathname]);
  const links = [
    { to: "/dashboard", label: "Dashboard", icon: Home },
    { to: "/analyze/url", label: "Analyze URL", icon: LinkIcon },
    { to: "/analyze/message", label: "Analyze message", icon: MessageCircle },
    { to: "/analyze/screenshot", label: "Screenshot scan", icon: FileImage },
    { to: "/history", label: "Analysis history", icon: Clock3 },
    { to: "/awareness", label: "Safety awareness", icon: ShieldCheck }
  ];
  return <div className="app-shell">
    {mobileOpen && <button className="mobile-scrim" aria-label="Close menu" onClick={() => setMobileOpen(false)} />}
    <aside className={"sidebar" + (mobileOpen ? " sidebar-open" : "")}>
      <div className="sidebar-brand"><Brand light /><button className="icon-button sidebar-close" aria-label="Close navigation" onClick={() => setMobileOpen(false)}><X /></button></div>
      <div className="sidebar-label">WORKSPACE</div>
      <nav className="sidebar-nav">{links.map(({ to, label, icon: Icon }) => <NavLink key={to} to={to} className={({ isActive }) => "sidebar-link" + (isActive ? " active" : "")}><Icon size={18} /><span>{label}</span></NavLink>)}</nav>
      <div className="sidebar-bottom">
        <div className="user-card"><span className="avatar">{user.email.charAt(0).toUpperCase()}</span><span className="user-meta"><b>{user.email.split("@")[0]}</b><small>{user.email}</small></span></div>
        <NavLink to="/profile" className="sidebar-link"><UserRound size={18} /><span>Profile & settings</span></NavLink>
        <button className="sidebar-link sidebar-button" onClick={onLogout}><LogOut size={18} /><span>Log out</span></button>
      </div>
    </aside>
    <div className="main-column">
      <header className="topbar">
        <button className="icon-button mobile-menu" aria-label="Open navigation" onClick={() => setMobileOpen(true)}><Menu /></button>
        <div className="topbar-crumb"><span>PHISHGUARD</span><ChevronRight size={15} /><b>{links.find((item) => item.to === location.pathname)?.label ?? "Your workspace"}</b></div>
        <div className="topbar-actions"><span className="topbar-status"><span className="status-dot"></span> Decision support</span><button className="icon-button" aria-label="Information"><CircleHelp size={19} /></button><span className="avatar avatar-small">{user.email.charAt(0).toUpperCase()}</span></div>
      </header>
      <main className="page-content"><Outlet /></main>
      <footer className="app-footer"><span>PHISHGUARD is a decision-support tool. A result cannot guarantee safety.</span><Link to="/awareness">Safety tips</Link></footer>
    </div>
  </div>;
}

function PageHeading({ eyebrow, title, text, action }: { eyebrow?: string; title: string; text?: string; action?: ReactNode }) {
  return <div className="page-heading"><div>{eyebrow && <span className="eyebrow dark-eyebrow">{eyebrow}</span>}<h1>{title}</h1>{text && <p>{text}</p>}</div>{action}</div>;
}

function Dashboard({ user }: { user: User }) {
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const refresh = useCallback(async () => {
    setLoading(true); setError(null);
    try { setItems(await api<HistoryItem[]>("/api/v1/history?limit=100")); }
    catch (e) { setError(e instanceof ApiError ? e : new ApiError(e instanceof Error ? e.message : "Could not load saved analyses.")); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  const counts = useMemo(() => ({
    url: items.filter((item) => item.analysis_type === "url").length,
    message: items.filter((item) => item.analysis_type === "message").length,
    screenshot: items.filter((item) => item.analysis_type === "screenshot").length
  }), [items]);
  const riskCounts = useMemo(() => ({
    elevated: items.filter((item) => item.risk_level === "high" || item.risk_level === "critical").length,
    review: items.filter((item) => item.risk_level === "guarded" || item.risk_level === "medium" || item.risk_level === "inconclusive" || item.risk_level === "needs_review").length,
    low: items.filter((item) => item.risk_level === "low").length
  }), [items]);
  return <>
    <PageHeading eyebrow="YOUR WORKSPACE" title={"Welcome back, " + user.email.split("@")[0]} text="Choose an analysis, then review its findings carefully." />
    {error && <div className="request-error"><Notice kind="warning">{error.message}</Notice>{error.retryable && <button type="button" className="text-button" onClick={() => void refresh()}>Try again</button>}</div>}
    <div className="stats-grid">
      <Stat icon={<LinkIcon />} label="URLs analyzed" value={loading ? "…" : String(counts.url)} tone="mint" />
      <Stat icon={<MessageCircle />} label="Messages analyzed" value={loading ? "…" : String(counts.message)} tone="blue" />
      <Stat icon={<FileImage />} label="Screenshots scanned" value={loading ? "…" : String(counts.screenshot)} tone="violet" />
    </div>
    <div className="dashboard-grid">
      <section className="panel quick-panel"><div className="panel-heading"><div><h2>Quick analysis</h2><p>Choose what you want to examine</p></div><Sparkles size={20} className="panel-spark" /></div>
        <div className="quick-grid">
          <QuickLink to="/analyze/url" icon={<LinkIcon />} title="Analyze URL" text="Review URL signals" color="mint" />
          <QuickLink to="/analyze/message" icon={<MessageCircle />} title="Analyze message" text="Review message signals" color="blue" />
          <QuickLink to="/analyze/screenshot" icon={<FileImage />} title="Scan screenshot" text="Extract text to review" color="violet" />
        </div>
      </section>
      <section className="panel risk-panel"><div className="panel-heading"><div><h2>Analysis overview</h2><p>From your saved summaries</p></div><ShieldCheck size={20} className="panel-spark" /></div>
        <div className="overview-number">{loading ? "…" : items.length}<small>Saved analyses</small></div>
        <div className="risk-rows"><RiskRow color="red" label="High / critical indication" value={riskCounts.elevated} /><RiskRow color="orange" label="Guarded / review / inconclusive" value={riskCounts.review} /><RiskRow color="green" label="Low indication" value={riskCounts.low} /></div>
      </section>
      <section className="panel recent-panel"><div className="panel-heading"><div><h2>Recent activity</h2><p>Your latest analysis summaries</p></div><Link to="/history" className="text-link">View all <ArrowRight size={15} /></Link></div>
        {loading ? <p className="muted" role="status">Loading saved summaries…</p> : items.length === 0 ? <EmptyState icon={<Clock3 />} title="No analyses yet" text="Your saved, sanitized summaries will appear here." /> : <div className="recent-list">{items.slice(0, 5).map((item) => <HistoryRow key={item.id} item={item} />)}</div>}
      </section>
      <section className="panel tips-panel"><div className="tips-icon"><ShieldCheck /></div><div><h2>Take a moment to verify</h2><p>Use a known website or contact method to check unexpected requests.</p><Link to="/awareness" className="text-link">Read safety tips <ArrowRight size={15} /></Link></div></section>
    </div>
  </>;
}

function Stat({ icon, label, value, tone }: { icon: ReactNode; label: string; value: string; tone: string }) {
  return <div className={"stat-card tone-" + tone}><span className="stat-icon">{icon}</span><span><b>{value}</b><small>{label}</small></span></div>;
}
function RiskRow({ color, label, value }: { color: string; label: string; value: number }) {
  return <div className="risk-row"><span className={"risk-dot " + color}></span><span>{label}</span><b>{value}</b></div>;
}
function QuickLink({ to, icon, title, text, color }: { to: string; icon: ReactNode; title: string; text: string; color: string }) {
  return <Link to={to} className={"quick-card tone-" + color}><span>{icon}</span><b>{title}</b><small>{text}</small><ArrowRight size={15} className="quick-arrow" /></Link>;
}

function AnalyzePage({ kind }: { kind: "url" | "message" | "screenshot" }) {
  const [input, setInput] = useState("");
  const [ocrText, setOcrText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<Analysis | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [retryKind, setRetryKind] = useState<"input" | "scan" | "review" | null>(null);
  const [ocrNotice, setOcrNotice] = useState("");
  const preview = useMemo(() => file ? URL.createObjectURL(file) : "", [file]);
  useEffect(() => () => { if (preview) URL.revokeObjectURL(preview); }, [preview]);
  const page = {
    url: { eyebrow: "URL INSPECTION", title: "Analyze a URL", text: "Inspect URL text for suspicious signals without opening or fetching the link." },
    message: { eyebrow: "MESSAGE INSPECTION", title: "Analyze a message", text: "Check email, SMS, or chat text for possible phishing and scam signals." },
    screenshot: { eyebrow: "SCREENSHOT INSPECTION", title: "Scan a screenshot", text: "Extract text and QR contents for review. If configured, the image is also sent to Google Gemini for optional visual analysis." }
  }[kind];
  function requestError(value: unknown, fallback: string): ApiError {
    if (value instanceof ApiError) return value;
    return new ApiError(value instanceof Error ? value.message : fallback);
  }
  async function analyzeInput() {
    setError(null); setRetryKind(null); setResult(null); setBusy(true);
    try {
      const response = kind === "url"
        ? await api<Analysis>("/api/v1/analyze/url", { method: "POST", body: JSON.stringify({ url: input }) })
        : await api<Analysis>("/api/v1/analyze/message", { method: "POST", body: JSON.stringify({ text: input }) });
      setResult(response);
    } catch (e) { setError(requestError(e, API_ERROR)); setRetryKind("input"); }
    finally { setBusy(false); }
  }
  async function submit(event: FormEvent) { event.preventDefault(); await analyzeInput(); }
  async function scanScreenshot() {
    if (!file) return;
    setError(null); setRetryKind(null); setOcrNotice(""); setOcrText(""); setBusy(true);
    const data = new FormData(); data.append("file", file);
    try {
      const response = await api<Analysis>("/api/v1/analyze/screenshot/scan", { method: "POST", body: data });
      setResult(response); setOcrText(response.extracted_text || "");
      setOcrNotice(response.notice || "Review extracted text and decoded QR contents carefully.");
    } catch (e) { setError(requestError(e, API_ERROR)); setRetryKind("scan"); }
    finally { setBusy(false); }
  }
  async function analyzeReviewedTextRequest() {
    setError(null); setRetryKind(null); setResult(null); setBusy(true);
    try {
      const response = await api<Analysis>("/api/v1/analyze/screenshot", { method: "POST", body: JSON.stringify({ text: ocrText }) });
      setResult(response);
    } catch (e) { setError(requestError(e, API_ERROR)); setRetryKind("review"); }
    finally { setBusy(false); }
  }
  async function analyzeReviewedText(event: FormEvent) { event.preventDefault(); await analyzeReviewedTextRequest(); }
  function retryRequest() {
    if (retryKind === "input") void analyzeInput();
    else if (retryKind === "scan") void scanScreenshot();
    else if (retryKind === "review") void analyzeReviewedTextRequest();
  }
  return <>
    <PageHeading eyebrow={page.eyebrow} title={page.title} text={page.text} />
    {error && <div className="request-error"><Notice kind="warning">{error.message}</Notice>{error.retryable && retryKind && <button type="button" className="text-button" onClick={retryRequest}>Try again</button>}</div>}
    <div className="analysis-layout">
      <section className="panel analysis-form-panel">
        <div className="analysis-intro"><span className="analysis-icon">{kind === "url" ? <LinkIcon /> : kind === "message" ? <MessageCircle /> : <FileImage />}</span><div><h2>{kind === "url" ? "Paste the link" : kind === "message" ? "Paste the message" : "Choose a screenshot"}</h2><p>{kind === "url" ? "Only the URL string is analyzed. It will not be opened." : kind === "message" ? "Include the wording as received. Do not share passwords or private codes." : "PNG, JPEG, or WEBP. Maximum 8 MB."}</p></div></div>
        {kind === "screenshot" ? <div className="field-stack">
          <label className="upload-box">{preview ? <img className="upload-preview" src={preview} alt="Selected screenshot preview" /> : <span className="upload-placeholder"><Upload size={25} /><b>Select a screenshot</b><small>PNG, JPG, WEBP · up to 8 MB</small></span>}
            <input type="file" accept="image/png,image/jpeg,image/webp" onChange={(e) => { setFile(e.target.files?.[0] ?? null); setOcrText(""); setResult(null); }} />
          </label>
          <button className="btn btn-orange" disabled={!file || busy} onClick={scanScreenshot}>{busy ? <><LoaderCircle className="spin" size={17} /> Checking screenshot…</> : <>Scan screenshot <ArrowRight size={16} /></>}</button>
          {busy && <p className="form-footnote" role="status" aria-live="polite">Image checks and optional visual review may take up to two minutes.</p>}
          {result?.decoded_qr_contents?.length ? <div className="result-section"><h3>QR contents extracted</h3><p className="form-footnote">Shown as plain text only. PHISHGUARD did not open these contents; treat them as untrusted.</p>{result.decoded_qr_contents.map((value, index) => <div className="warning-chip" key={index}><LinkIcon size={15} /><span>{value}</span></div>)}</div> : null}
          {result && <form onSubmit={analyzeReviewedText} className="field-stack review-box"><div className="review-heading"><div><h3>Review extracted text</h3><p>Correct any recognition mistakes, then optionally analyze the corrected text.</p></div><FileText size={19} /></div><textarea rows={8} value={ocrText} onChange={(e) => setOcrText(e.target.value)} maxLength={20000} /><div className="form-footnote">{ocrNotice}</div><button className="btn btn-teal" disabled={busy || !ocrText.trim()}>{busy ? <><LoaderCircle className="spin" size={17} /> Analyzing…</> : <>Analyze corrected text <ArrowRight size={16} /></>}</button></form>}
        </div> : <form onSubmit={submit} className="field-stack">
          <label htmlFor="analysis-input">{kind === "url" ? "URL" : "Message text"}</label>
          {kind === "url" ? <input id="analysis-input" type="url" placeholder="https://example.com/path" value={input} onChange={(e) => setInput(e.target.value)} required maxLength={4096} /> : <textarea id="analysis-input" rows={10} placeholder="Paste the suspicious message here…" value={input} onChange={(e) => setInput(e.target.value)} required maxLength={20000} />}
          <div className="form-footnote">{kind === "url" ? "We do not navigate to the submitted URL." : input.length + " / 20,000 characters"}</div>
          <button className="btn btn-orange" disabled={busy || !input.trim()}>{busy ? <><LoaderCircle className="spin" size={17} /> Analyzing…</> : <>Analyze {kind === "url" ? "URL" : "message"} <ArrowRight size={16} /></>}</button>
        </form>}
        <div className="caution-note"><ShieldCheck size={18} /><span>Results are decision-support signals. Verify unexpected requests using a trusted contact method.</span></div>
      </section>
      <section className="result-column">
        {result ? <ResultCard result={result} /> : <div className="panel result-empty"><div className="result-empty-icon"><Sparkles /></div><h2>Your result will appear here</h2><p>We’ll show model findings and explainable signals only when the real analysis service responds.</p><div className="result-checklist"><span><CheckCircle2 size={16} /> No guaranteed-safe claims</span><span><CheckCircle2 size={16} /> No fabricated scores</span><span><CheckCircle2 size={16} /> Clear analysis limits</span></div></div>}
      </section>
    </div>
  </>;
}

function ResultCard({ result }: { result: Analysis }) {
  const elevated = result.risk_level === "high" || result.risk_level === "critical";
  const inconclusive = result.risk_level === "inconclusive";
  const evidence = result.evidence ?? [];
  const limitations = result.limitations ?? [];
  const resultIcon = elevated ? <AlertTriangle /> : inconclusive ? <CircleHelp /> : <ShieldCheck />;
  const resultTone = elevated ? "result-high" : inconclusive ? "result-inconclusive" : result.risk_level === "low" ? "result-low" : "result-review";
  return <section className="panel result-card">
    <div className="result-header"><span className={"result-status " + resultTone}>{resultIcon}</span><div><span className="eyebrow dark-eyebrow">ANALYSIS RESULT</span><h2>{labelText(result.classification)}</h2><p>{labelText(result.risk_level)} indication</p></div></div>
    {result.notice && <Notice kind={inconclusive ? "warning" : "info"}>{result.notice}</Notice>}
    {inconclusive && <Notice kind="warning">Inconclusive means there was not enough verified evidence. It does not mean this content is safe.</Notice>}
    <div className="score-note"><b>{result.risk_score == null ? "No score" : `${result.risk_score}/100`}</b><span>{result.risk_score == null ? "Insufficient verified evidence for a numeric score." : "Provisional deterministic indicator score; not a calibrated probability."} Risk bands do not guarantee safety.</span></div>
    {result.model_findings?.notice && <p className="form-footnote">{result.model_findings.notice}</p>}
    {result.model_findings?.summary && <p>{result.model_findings.summary}</p>}
    {!!(evidence.length || result.model_findings?.evidence?.length) && <div className="result-section"><h3>Evidence and provenance</h3>{evidence.length ? evidence.map((item, index) => <div className="warning-chip evidence-item" key={`${item.category}-${item.source}-${index}`}><AlertTriangle size={15} /><span>{item.description}<small>{item.provenance === "ai_candidate" ? "AI candidate · unverified context · not scored" : `${labelText(item.source)} · ${labelText(item.verification_status)}${item.points > 0 ? ` · ${item.points} provisional points` : " · informational"}`}</small></span></div>) : result.model_findings?.evidence?.map((item, index) => <div className="warning-chip" key={index}><AlertTriangle size={15} /><span>{item}</span></div>)}</div>}
    {result.scoring_metadata && <details className="result-section scoring-details"><summary>Scoring method and limits</summary><p className="form-footnote">Ruleset {result.scoring_metadata.ruleset_version}; {result.scoring_metadata.method.replaceAll("-", " ")}. Calibration status: {labelText(result.scoring_metadata.calibration_status)}.</p><p className="form-footnote">Band thresholds: guarded ≥ {result.scoring_metadata.band_thresholds.guarded_min}, medium ≥ {result.scoring_metadata.band_thresholds.medium_min}, high ≥ {result.scoring_metadata.band_thresholds.high_min}, critical ≥ {result.scoring_metadata.band_thresholds.critical_min}. Scores are not calibrated probabilities.</p>{result.confidence && <><p className="form-footnote">Confidence: {labelText(result.confidence.level)}. {result.confidence.rationale}</p>{result.confidence.notes?.map((note, index) => <p className="form-footnote" key={index}>{note}</p>)}</>}{result.scoring_metadata.inconclusive_reason && <p className="form-footnote">Reason: {labelText(result.scoring_metadata.inconclusive_reason)}.</p>}</details>}
    {!!limitations.length && <details className="result-section"><summary>Analysis limitations</summary>{limitations.map((item, index) => <p className="form-footnote" key={index}>{item}</p>)}</details>}
    {result.model_findings?.recommended_action && <div className="recommendation"><ShieldCheck size={18} /><span>{result.model_findings.recommended_action}</span></div>}
    <div className="recommendation"><ShieldCheck size={18} /><span>When a message asks for money, credentials, or urgent action, verify it through a known official channel.</span></div>
  </section>;
}

function HistoryPage() {
  const [rows, setRows] = useState<HistoryItem[]>([]);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [retryDeleteId, setRetryDeleteId] = useState<string | null>(null);
  const refresh = useCallback(async () => {
    setLoading(true); setError(null); setRetryDeleteId(null);
    try { setRows(await api<HistoryItem[]>("/api/v1/history?limit=100")); }
    catch (e) { setError(e instanceof ApiError ? e : new ApiError(e instanceof Error ? e.message : "Could not load saved summaries.")); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  async function remove(id: string) {
    setError(null); setRetryDeleteId(null);
    try { await api("/api/v1/history/" + encodeURIComponent(id), { method: "DELETE" }); setRows((old) => old.filter((row) => row.id !== id)); }
    catch (e) {
      const apiError = e instanceof ApiError ? e : new ApiError(e instanceof Error ? e.message : "Could not delete this summary.");
      setError(apiError);
      if (apiError.retryable) setRetryDeleteId(id);
    }
  }
  return <>
    <PageHeading eyebrow="YOUR RECORDS" title="Analysis history" text="PHISHGUARD saves sanitized summaries, not submitted content. If configured, URL/message text may be sent to Groq, and screenshot images may be sent to Google Gemini for analysis." />
    {error && <div className="request-error"><Notice kind="warning">{error.message}</Notice>{error.retryable && <button type="button" className="text-button" onClick={() => retryDeleteId ? void remove(retryDeleteId) : void refresh()}>Try again</button>}</div>}
    <section className="panel history-panel">{loading ? <p className="muted" role="status">Loading saved summaries…</p> : rows.length === 0 ? <EmptyState icon={<Clock3 />} title="No saved analyses" text="Your saved, sanitized summaries will appear here." /> :
      <div className="table-wrap"><table><thead><tr><th>When</th><th>Type</th><th>Result</th><th>Risk indication</th><th></th></tr></thead><tbody>{rows.map((row) => <tr key={row.id}><td>{new Date(row.created_at * 1000).toLocaleString()}</td><td>{labelText(row.analysis_type)}</td><td>{labelText(row.classification)}</td><td><span className={"pill " + riskPillClass(row.risk_level)}>{labelText(row.risk_level)}</span></td><td><button className="text-button danger-text" onClick={() => remove(row.id)}>Delete</button></td></tr>)}</tbody></table></div>}
    </section>
  </>;
}

function AwarenessPage() {
  const tips = [
    ["Pause on urgency", "Scammers may pressure you to act before you can verify a request."],
    ["Check using a known route", "Open the official app or type a trusted address yourself instead of following a message link."],
    ["Keep secrets private", "Do not share passwords, PINs, one-time codes, or recovery phrases in response to an unexpected message."],
    ["Verify unusual payment requests", "Contact the person or organization using a number or address you already trust."]
  ];
  return <><PageHeading eyebrow="SECURITY AWARENESS" title="Pause. Check. Verify." text="Practical steps that help you make a safer decision." /><div className="awareness-grid">{tips.map(([title, text], i) => <article className="panel awareness-card" key={title}><span className="awareness-number">0{i + 1}</span><span className="awareness-icon"><ShieldCheck /></span><h2>{title}</h2><p>{text}</p></article>)}</div><Notice kind="info">Analysis tools can make mistakes. If unsure, do not reply or click; contact the organization independently.</Notice></>;
}

function ProfilePage({ user, onLogout }: { user: User; onLogout: () => void }) {
  return <><PageHeading eyebrow="ACCOUNT" title="Profile & settings" text="Your PHISHGUARD account." /><section className="panel profile-card"><span className="avatar profile-avatar">{user.email.charAt(0).toUpperCase()}</span><div><span className="eyebrow dark-eyebrow">SIGNED IN AS</span><h2>{user.email}</h2><p>Analysis history is private to your account. You can delete summaries from the History page.</p></div><button className="btn btn-ghost" onClick={onLogout}><LogOut size={16} /> Log out</button></section></>;
}

function AuthScreen({ onAuthenticated }: { onAuthenticated: (user: User) => void }) {
  const location = useLocation(); const navigate = useNavigate();
  const mode = location.pathname === "/register" ? "register" : location.pathname === "/forgot-password" ? "forgot" : location.pathname === "/reset-password" ? "reset" : "login";
  const query = new URLSearchParams(location.search);
  const [email, setEmail] = useState(query.get("email") ?? "");
  const [password, setPassword] = useState("");
  const [token, setToken] = useState(query.get("token") ?? "");
  const [busy, setBusy] = useState(false); const [error, setError] = useState(""); const [notice, setNotice] = useState("");
  const title = mode === "register" ? "Create your account" : mode === "forgot" ? "Reset your password" : mode === "reset" ? "Choose a new password" : "Welcome back";
  async function submit(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    try {
      if (mode === "login" || mode === "register") {
        const user = await api<User>("/api/v1/auth/" + (mode === "login" ? "login" : "register"), { method: "POST", body: JSON.stringify({ email, password }) });
        onAuthenticated(user); navigate("/dashboard");
      } else if (mode === "forgot") {
        const result = await api<{ message: string }>("/api/v1/auth/forgot-password", { method: "POST", body: JSON.stringify({ email }) });
        setNotice(result.message);
      } else {
        const result = await api<{ message: string }>("/api/v1/auth/reset-password", { method: "POST", body: JSON.stringify({ email, token, new_password: password }) });
        setNotice(result.message); setPassword("");
      }
    } catch (e) { setError(e instanceof Error ? e.message : "Request failed."); }
    finally { setBusy(false); }
  }
  return <main className="auth-page"><div className="auth-aside"><Brand light /><div className="auth-aside-copy"><span className="eyebrow">PHISHGUARD</span><h1>Stay alert.<br /><span>Stay informed.</span></h1><p>Understand warning signs before you take action.</p><div className="auth-shield"><ShieldCheck size={92} /></div></div><small>Predictions are indicators, not guarantees.</small></div><section className="auth-main"><div className="auth-card"><Link to="/" className="back-link">← Back to home</Link><span className="eyebrow dark-eyebrow">{mode === "register" ? "JOIN PHISHGUARD" : mode === "forgot" || mode === "reset" ? "ACCOUNT RECOVERY" : "SECURE SIGN IN"}</span><h2>{title}</h2><p className="auth-subtitle">{mode === "register" ? "Create an account to keep your analysis summaries together." : mode === "forgot" ? "If an account matches, recovery instructions will be sent when email delivery is configured." : mode === "reset" ? "Use the one-time link from your email. It expires after a short time." : "Sign in to view your workspace and saved summaries."}</p>
      {error && <Notice kind="warning">{error}</Notice>}{notice && <Notice kind="success">{notice}</Notice>}
      <form onSubmit={submit} className="field-stack"><label htmlFor="email">Email address</label><input id="email" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required maxLength={254} disabled={mode === "reset" && !!query.get("email")} />
        {(mode === "login" || mode === "register") && <><label htmlFor="password">{mode === "register" ? "Password (12 characters minimum)" : "Password"}</label><input id="password" type="password" autoComplete={mode === "register" ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} required minLength={mode === "register" ? 12 : 1} maxLength={128} /></>}
        {mode === "reset" && <><label htmlFor="reset-token">One-time token</label><input id="reset-token" value={token} onChange={(e) => setToken(e.target.value)} required minLength={32} maxLength={128} /><label htmlFor="new-password">New password</label><input id="new-password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} maxLength={128} /></>}
        <button className="btn btn-orange auth-submit" disabled={busy}>{busy ? <><LoaderCircle className="spin" size={17} /> Please wait…</> : mode === "register" ? "Create account" : mode === "forgot" ? "Send reset request" : mode === "reset" ? "Reset password" : "Log in"}</button>
      </form>
      <div className="auth-links">{mode === "login" && <><Link to="/forgot-password">Forgot password?</Link><span>New to PHISHGUARD? <Link to="/register">Create account</Link></span></>}{mode === "register" && <span>Already have an account? <Link to="/login">Log in</Link></span>}{(mode === "forgot" || mode === "reset") && <Link to="/login">Return to log in</Link>}</div>
      <div className="auth-privacy"><ShieldCheck size={16} /> Your password is never stored as plain text.</div>
    </div></section></main>;
}

function Notice({ kind, children }: { kind: "warning" | "info" | "success"; children: ReactNode }) {
  const Icon = kind === "warning" ? AlertTriangle : kind === "success" ? CheckCircle2 : ShieldCheck;
  return <div className={"notice notice-" + kind}><Icon size={17} /><span>{children}</span></div>;
}
function EmptyState({ icon, title, text }: { icon: ReactNode; title: string; text: string }) {
  return <div className="empty-state"><span>{icon}</span><h3>{title}</h3><p>{text}</p></div>;
}
function riskPillClass(level: RiskLevel): string {
  if (level === "high" || level === "critical") return "pill-high";
  if (level === "low") return "pill-low";
  if (level === "inconclusive") return "pill-inconclusive";
  return "pill-review";
}
function HistoryRow({ item }: { item: HistoryItem }) {
  const Icon = item.analysis_type === "url" ? LinkIcon : item.analysis_type === "message" ? MessageCircle : FileImage;
  return <div className="history-row"><span className="history-type-icon"><Icon size={16} /></span><span className="history-row-main"><b>{labelText(item.classification)}</b><small>{labelText(item.analysis_type)} · {new Date(item.created_at * 1000).toLocaleString()}</small></span><span className={"pill " + riskPillClass(item.risk_level)}>{labelText(item.risk_level)}</span></div>;
}
function labelText(value: string): string {
  return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export default function App() {
  const [user, setUser] = useState<User | null | undefined>(undefined);
  const [sessionError, setSessionError] = useState<ApiError | null>(null);
  const navigate = useNavigate();
  const loadSession = useCallback(async () => {
    setSessionError(null);
    try { setUser(await api<User>("/api/v1/me")); }
    catch (e) {
      if (e instanceof ApiError && e.status === 401) setUser(null);
      else {
        setUser(null);
        setSessionError(e instanceof ApiError ? e : new ApiError(e instanceof Error ? e.message : "Could not connect to PHISHGUARD."));
      }
    }
  }, []);
  useEffect(() => { void loadSession(); }, [loadSession]);
  function authenticated(nextUser: User) { setSessionError(null); setUser(nextUser); }
  async function logout() {
    try { await api("/api/v1/auth/logout", { method: "POST" }); } catch { /* local signed-out view still clears */ }
    setUser(null); navigate("/login");
  }
  if (sessionError) return <main className="session-error-page"><section className="panel"><Brand /><h1>Could not check your session</h1><Notice kind="warning">{sessionError.message}</Notice><button className="btn btn-orange" onClick={() => void loadSession()}>Try again</button></section></main>;
  return <Routes>
    <Route path="/" element={user ? <Navigate to="/dashboard" replace /> : <Landing />} />
    <Route path="/login" element={<AuthScreen onAuthenticated={authenticated} />} />
    <Route path="/register" element={<AuthScreen onAuthenticated={authenticated} />} />
    <Route path="/forgot-password" element={<AuthScreen onAuthenticated={authenticated} />} />
    <Route path="/reset-password" element={<AuthScreen onAuthenticated={authenticated} />} />
    <Route element={<Protected user={user} />}>
      <Route element={<AppShell user={user as User} onLogout={logout} />}>
        <Route path="/dashboard" element={<Dashboard user={user as User} />} />
        <Route path="/analyze/url" element={<AnalyzePage kind="url" />} />
        <Route path="/analyze/message" element={<AnalyzePage kind="message" />} />
        <Route path="/analyze/screenshot" element={<AnalyzePage kind="screenshot" />} />
        <Route path="/history" element={<HistoryPage />} />
        <Route path="/awareness" element={<AwarenessPage />} />
        <Route path="/profile" element={<ProfilePage user={user as User} onLogout={logout} />} />
      </Route>
    </Route>
    <Route path="*" element={<Navigate to="/" replace />} />
  </Routes>;
}
