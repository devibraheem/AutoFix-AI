// Types follow docs/api-v1.md. Nullable fields are modelled as null / optional.

export type Platform = 'web' | 'android'

export interface Me {
  id: string
  email: string
  display_name: string | null
  created_at: string
}

export interface AgentCapability {
  id: string
  name: string
  description: string
  platforms: Platform[]
  implemented: boolean
  available: boolean
  reason: string | null
  requires: string[]
  selectable: boolean
}

export interface Capabilities {
  agents: AgentCapability[]
  integrations: {
    llm: { configured: boolean; provider: string }
    mobsf: { configured: boolean }
    queue: { backend: 'celery+redis' | 'inline'; online: boolean }
    android_worker: { online: boolean }
    repair?: RepairCapability
    safe_scan?: { available: boolean; reputation_lookup: boolean; rate_per_hour: number }
  }
  limits: { max_apk_mb: number; scan_max_agents: number }
}

export interface Project {
  id: string
  name: string
  platform: Platform
  repository_url: string | null
  created_at: string
  scan_count: number
  last_scan_at: string | null
}

export interface ProjectCreate {
  name: string
  platform: Platform
  repository_url?: string
}

export type AuthorizationTarget = 'web_host' | 'android_package' | 'repository'

export interface Authorization {
  id: string
  target_type: AuthorizationTarget
  target_value: string
  statement: string
  granted_at: string
  expires_at: string | null
  revoked_at: string | null
}

export interface AuthorizationCreate {
  target_type: AuthorizationTarget
  target_value: string
  statement: string
  expires_at?: string
}

export interface ApkUploadResult {
  apk_sha256: string
  package: string | null
  version: string | null
  authorization: unknown
  apk: Record<string, unknown> | null
}

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
export type AgentState = 'queued' | 'running' | 'completed' | 'failed' | 'skipped' | 'unavailable'

export interface AgentProgress {
  agent_id: string
  state: AgentState
  started_at: string | null
  finished_at: string | null
  duration_seconds: number | null
  findings_count: number | null
  detail: string | null
}

export interface ScanCounts {
  functional: number | null
  runtime_error: number | null
  ux: number | null
  security: number | null
  performance: number | null
  confirmed: number | null
  false_alarms: number | null
  verified_repairs: number | null
}

export interface Scan {
  id: string
  project_id: string
  platform: Platform
  target: string
  status: ScanStatus
  enabled_agents: string[]
  created_at: string
  started_at: string | null
  finished_at: string | null
  error: string | null
  progress: { agents: AgentProgress[]; current_step: string | null } | null
  counts: ScanCounts | null
}

export interface ExpectedBehavior {
  expected_statuses?: Record<string, number[]>
  allowed_console_substrings?: string[]
}

export interface SecurityAuthorization {
  kind: 'verified_ownership' | 'documented_authorization'
  reference?: string
  approver?: string
  hosts?: string[]
  expires_at?: string
}

export interface ScanCreate {
  project_id: string
  platform: Platform
  target: string
  agents: string[]
  attestation: true
  objective?: string
  expected_behavior?: ExpectedBehavior
  security_authorization?: SecurityAuthorization
  idempotency_key?: string
}

export interface ScanCreateResponse {
  scan: Scan
  auto_added_agents: string[]
}

export interface ScanEvent {
  seq: number
  ts: string
  agent_id: string | null
  type: string
  message: string
}

export type FindingCategory = 'functional' | 'runtime_error' | 'ux' | 'security' | 'performance'
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type ValidationStatus =
  | 'unvalidated'
  | 'confirmed_bug'
  | 'agent_error'
  | 'environment_failure'
  | 'expected_behavior'
  | 'inconclusive'

export interface EvidenceRef {
  id: string
  kind: 'screenshot' | 'dom' | 'har' | 'log' | 'video' | 'report' | 'trace'
  metadata?: Record<string, unknown> | null
}

export interface Finding {
  id: string
  scan_id: string
  title: string
  description: string | null
  category: FindingCategory
  source_agent: string
  severity: Severity
  confidence: number | null
  affected_resource: string | null
  evidence: EvidenceRef[]
  reproduction: {
    steps?: string[]
    expected?: string | null
    actual?: string | null
    environment?: Record<string, unknown>
  } | null
  validation_status: ValidationStatus
  repair_eligible: boolean
  classification: string | null
  solution: { text: string; automatic_repair_possible: boolean } | null
}

export interface EvidenceUrl {
  url: string
  expires_in_seconds: number
  kind: string
  content_type: string | null
}

export type ValidationDecision =
  | 'confirmed_defect'
  | 'agent_mistake'
  | 'environment_failure'
  | 'expected_behavior'
  | 'uncertain'

export interface ValidationTest {
  test_id: string
  description: string
  gain: number | null
  cost: number | null
  attempts: number | null
  priority: number | null
  outcome: string | null
  phase: string | null
}

export interface ValidationEntry {
  finding_id: string
  title: string
  decision: ValidationDecision
  evidence_level: string | number | null
  stop_reason: string | null
  total_cost: number | null
  tests: ValidationTest[]
}

export interface PerformanceReport {
  metrics: unknown[]
  environment: Record<string, unknown> | null
  lab_vs_field: unknown
}

export type RepairStatus =
  | 'proposed' | 'applied_to_branch' | 'rejected' | 'verified' | 'failed'
  | 'queued' | 'running' | 'awaiting_approval' | 'approved' | 'branch_published' | 'pull_request_created'
  | 'suggestions_only' | 'manual_review_required' | 'uncertain' | 'ineligible' | 'cancelled'

export interface Verification {
  fixed: boolean | null
  regressions_found: boolean | number | null
  notes: string | null
  created_at: string | null
  verdict?: string | null
}

export interface RepairAttempt {
  attempt: number | null
  outcome: string | null
  violations: string[]
  verdict: string | null
}

export interface RepairSource {
  kind: 'local' | 'github'
  path?: string
  repo?: string
  base_branch?: string
}

export interface RepairStartBody {
  source: RepairSource
  app: {
    build_command?: string[] | null
    test_command?: string[] | null
    start_command?: string[] | null
    ready_path?: string
  }
  attestation: boolean
  security_change_approved?: boolean
  allow_unvalidated?: boolean
}

export interface RepairCapability {
  available: boolean
  problems: string[]
  llm_configured: boolean
  local_roots: number
  github_repos: string[]
  github_token_configured: boolean
  never_merges_or_deploys: boolean
}

export interface Repair {
  id: string
  finding_id: string
  finding_title: string
  status: RepairStatus
  root_cause: string | null
  diff: string | null
  target_branch: string | null
  suggestion: string | null
  approved_by_developer: boolean
  created_at: string
  verification: Verification | null
  reason?: string | null
  explanation?: string | null
  finished_at?: string | null
  source?: RepairSource | null
  changed_files?: string[]
  base_branch?: string | null
  repair_branch?: string | null
  patch_commit?: string | null
  publication?: { published_to?: string; branch?: string; pull_request?: { number: number; url: string; draft: boolean } } | null
  attempts?: RepairAttempt[]
  limitations?: string[] | null
  workspace_available?: boolean
  stages?: RepairStage[]
  final?: FinalStatus | null
  patch_review?: PatchReviewInfo | null
  reverification?: { state: 'queued' | 'running' | 'done'; final?: FinalStatus; reasons?: string[] } | null
  comparison?: RepairComparison | null
}

export type FinalStatusName = 'verified' | 'partially_verified' | 'failed' | 'regression_detected' | 'blocked'
export interface FinalStatus {
  status: FinalStatusName
  reasons: string[]
}
export interface RepairStage {
  stage: string
  agent: string
  status: 'running' | 'done' | 'failed' | 'skipped'
  seconds: number | null
  summary: string
}
export interface PatchReviewInfo {
  state: 'reviewed' | 'unavailable'
  verdict?: 'ok' | 'concerns' | 'blocking'
  side_effects?: string[]
  expected_impact?: string
  notes?: string
  reason?: string
}
export interface RepairComparison {
  validation_before: string | null
  functional_before: { reproduced_on_unmodified_code: boolean | null; tests: string }
  repair: { files: string[] | null; branch: string | null; commit: string | null }
  build: boolean | null
  functional_after: { original_failure_fixed: boolean | null; tests: string }
  regression: { ok: boolean | null; warnings: string[] }
  remaining_issues: string[]
}
export interface RepairReadiness {
  scan_id: string
  ready: boolean
  chain: string
  steps: { id: string; label: string; state: string; detail: string | null; action: { id: string; label: string; agents?: string[]; project_id?: string; target?: string } | null }[]
}
export interface RepairHistoryRow {
  id: string
  scan_id: string
  finding_title: string
  status: string
  reason: string | null
  created_at: string
  changed_files: string[]
  repair_branch: string | null
  final_status: FinalStatusName | null
}

export interface WorkerInfo {
  worker_id: string
  last_seen: string | null
  online: boolean
  android_version: string | null
  device_model: string | null
  device_kind: string | null
  state: string | null
}

export interface AndroidWorkers {
  worker_online: boolean
  workers: WorkerInfo[]
  queue: { queued: number | null; running: number | null } | null
  current_job: { scan_id: string; phase: string | null } | null
}

export interface Experiment {
  id: string
  name: string
  hypothesis: string | null
  status: string
  config: unknown
  results: unknown
  completed_at: string | null
  source: string | null
}

export interface AuditEntry {
  id: string
  action: string
  entity_type: string | null
  entity_id: string | null
  created_at: string
  details: unknown
}

export interface Settings {
  profile: unknown
  retention_days: number | null
  integrations: unknown
}

// ---- Safe Scan (Phase 10): read-only inspection of any public URL
export type SafeScanLevel = 'no_strong_risk_signals' | 'some_concerns' | 'multiple_risk_signals'
export type SafeFindingCategory = 'trust' | 'security' | 'privacy' | 'performance' | 'accessibility' | 'content' | 'usability'
export type SafeSeverity = 'high' | 'medium' | 'low' | 'info'

export interface SafeAdvice {
  catalogued: boolean
  root_cause: string | null
  impact: string | null
  fix: string
  code: { label: string; language: string; before: string; after: string; check?: { status: 'verified' | 'not_fixed' | 'side_effect' | 'not_checkable'; detail: string } }[]
}

export interface PageViewMarker {
  source: 'finding' | 'design'
  finding: number
  location: number
  id: string | null
  title: string
  severity: SafeSeverity
  kind: string | null
  what: string | null
  selector: string | null
  line: number | null
  fix?: string | null
  advice?: SafeAdvice
  n?: number
  boxes?: { x: number; y: number; w: number; h: number }[]
  reason?: string
  /** Set by the viewer when several elements of one finding are shown as one issue. */
  members?: PageViewMarker[]
}

export interface PageView {
  status: 'ok' | 'failed'
  error: string | null
  page: string
  viewport: string
  image: string | null
  width?: number
  height?: number
  page_height?: number
  truncated?: boolean
  markers: PageViewMarker[]
  not_found?: PageViewMarker[]
  unplaced: PageViewMarker[]
}

export interface SafeVerification {
  status: 'confirmed' | 'suspected' | 'needs_review'
  method: string
  detail: string
  checked_at: string
}

export interface SafeVerificationSummary {
  counts: { confirmed: number; suspected: number; needs_review: number }
  total: number
  pages_read_again: number
  browser_pages_reopened: number
  seconds: number
  checked_at: string
  limit: string
}

export type CrewStatus = 'none' | 'running' | 'completed' | 'partial' | 'unavailable' | 'failed' | 'cancelled'

export interface CrewAgent {
  id: 'planner' | 'investigator' | 'skeptic' | 'reporter'
  name: string
  role: string
  status: 'waiting' | 'working' | 'done' | 'failed' | 'skipped'
  steps: number
  note: string
}

export interface CrewTraceItem {
  n: number
  t: number
  agent: CrewAgent['id']
  kind: 'think' | 'model' | 'tool' | 'decision' | 'rejected' | 'error'
  text: string
  tool?: string
  args?: string
  result?: string
  tokens?: number
  seconds?: number
}

export interface CrewAnalysis {
  finding_id: string
  root_cause: string
  impact: string
  fix: string
  code: string
  confidence: 'high' | 'medium' | 'low'
  evidence_refs: string[]
  evidence: Record<string, string>
  verdict: 'accepted' | 'weakened' | 'not_reviewed' | 'pending'
  skeptic_note: string
}

export interface CrewResult {
  status: CrewStatus
  reason: string | null
  started_at: string
  seconds: number
  model: string | null
  provider: string | null
  agents: CrewAgent[]
  plan: { strategy: string; priorities: { finding_id: string; reason: string }[]; pages_to_read: { url: string; reason: string }[] } | null
  analyses: Record<string, CrewAnalysis>
  rejected: { finding_id: string; stage: string; reason: string }[]
  /** Claims the Skeptic or the code check objected to that went back to the Investigator for one rewrite. */
  revised?: { finding_id: string; first_objection: string; outcome: string }[]
  /** The LangGraph path this run really took, e.g. plan, investigate, review, revise, review, report. */
  graph?: { engine: string; path: string[] } | null
  /** Set when the main model had no quota left (or was gone) and the run moved to another model. */
  model_switches?: { from: string; to: string; why: string }[]
  brief: { headline: string; actions: { title: string; why: string; finding_ids: string[]; effort: string }[]; limits: string } | null
  tool_reads: number
  injection_phrases_removed: number
  counts: { analysed: number; kept: number; rejected: number; accepted: number; weakened: number }
  usage: { provider: string; model: string; requests: number; failed_requests: number; prompt_tokens: number; completion_tokens: number; total_tokens: number; total_latency_seconds: number } | null
  trace: CrewTraceItem[]
  limit: string
}

/** Live state returned while the crew runs (`trace` holds only the lines after `since`). */
export interface CrewState {
  status: CrewStatus
  reason?: string | null
  seconds?: number
  agents: CrewAgent[]
  trace: CrewTraceItem[]
  trace_total: number
  crew: CrewResult | null
  scan?: SafeScan
}

export interface SafeFinding {
  id: string
  category: SafeFindingCategory
  severity: SafeSeverity
  title: string
  detail: string
  evidence: unknown
  agent?: string
  /** Pages (addresses) this finding was seen on; empty for site-wide findings. */
  pages?: string[]
  /** Exact places: page, header, cookie, or line and element of the page source. Capped; `locations_total` is the real count. */
  locations?: SafeLocation[]
  locations_total?: number
  /** Second reading of the affected places. Missing until the verification ran. */
  verification?: SafeVerification
  /** Root cause, impact and fix from a written catalogue; code fixes are built from the quoted source line. */
  advice?: SafeAdvice
  /** Written by the AI crew for THIS site (only when it ran, and only if it survived the code check and the Skeptic). */
  ai?: CrewAnalysis | null
  /** AI code suggestion for a finding the catalogue has no code for (asked on demand, checked by code). */
  ai_code?: AiCodeSuggestion | null
}

export interface AiCodeSuggestion {
  status: 'ready' | 'none' | 'unavailable' | 'failed' | 'not_needed' | 'unknown_finding'
  model?: string
  reason?: string | null
  note?: string
  fixes?: { label: string; language: string; before: string; after: string; where_to_apply: string; why_it_works: string; confidence: string; check?: { status: 'verified' | 'not_checkable'; detail: string } }[]
  rejected?: { label: string; reason: string }[]
}

export interface SafeLocation {
  page: string
  kind: 'header' | 'cookie' | 'element' | 'source' | 'page'
  what: string
  line: number | null
  snippet: string | null
  selector: string | null
  url: string | null
}

/** Pictures of security findings with the problem boxed. Returned once, never stored. `finding` and `location` are indexes into report.findings[].locations. */
export interface SecurityEvidence {
  shots: { finding: number; location: number; image: string; boxes: number; viewport: string }[]
  pages_visited: number
  candidates: number
  skipped: { page: string; reason: string }[]
}

export interface SafeJob {
  id: string
  status: 'running' | 'done' | 'failed' | 'cancelled'
  phase: string
  pages_done: number
  pages_found: number
  current_url: string | null
  elapsed_seconds: number
  scan?: SafeScan
  error?: string
  /** The ONE scan: one row per pipeline stage, filled live. */
  stages?: PipelineStage[]
  scan_id?: string | null
  /** Live crawl counters (dashboard) and the saved crawl that can be continued. */
  coverage?: LiveCoverage
  crawl_id?: string
  /** A7's live work list. */
  retests?: RetestItem[]
}

export interface RetestItem {
  finding_id: string
  title: string
  kind: 'http' | 'browser' | 'lighthouse'
  status: 'pending' | 'running' | 'completed' | 'failed'
  attempts: number
  outcome: string | null
  detail: string | null
}

export interface LiveCoverage {
  discovered: number
  crawled: number
  pending: number
  processing: number
  failed: number
  skipped: number
  skip_reasons?: Record<string, number>
}

export interface CrawlJobInfo {
  id: string
  status: 'completed' | 'partial' | 'stopped' | 'failed'
  resumable: boolean
  resumed: boolean
}

export interface PipelineStage {
  id: string
  name: string
  level: 'read_only' | 'authorized'
  does: string
  status: 'pending' | 'running' | 'completed' | 'skipped' | 'failed'
  detail: string | null
  seconds: number | null
}

export interface LiveFixItem {
  finding_id: string
  title: string
  category: string
  severity: string
  validation_status: string
  a6: { source: string; summary: string; fixes: { title: string; likelihood: string; detail: string }[]; llm_error?: string }
  a7: { method: string | null; outcome: 'still_reproducible' | 'not_reproduced' | 'not_retestable' | 'error'; detail: string }
}

export interface LiveFixes { mode: 'live'; host: string; items: LiveFixItem[]; not_covered: number; note: string }

export interface RepairOutcome {
  finding_id: string
  title: string
  repair_id: string
  status: string
  reason: string | null
  explanation: string | null
  changed_files: string[]
  diff: string
  verification: { verdict: string | null; fixed: boolean; notes: string | null } | null
  needs_approval: boolean
}

export interface RepairSourceInput {
  source: { kind: 'local'; path: string } | { kind: 'github'; repo: string }
  attestation: boolean
  security_change_approved: boolean
}

export interface DeepAgentRow {
  agent_id: string
  state: string
  detail: string | null
  findings_count: number | null
  duration_seconds?: number | null
}

export interface DeepSection {
  scan_id: string
  status: string
  error: string | null
  agents: DeepAgentRow[]
  findings: number
}

export interface SafeAgent {
  id: string
  name: string
  does: string
  status: 'completed' | 'skipped' | 'pending' | 'failed'
  findings: number
  detail: string | null
  checks: string[]
}

export interface BrowserPageRow {
  url: string
  ok: boolean
  error: string | null
  status: number | null
  console_errors: number
  script_errors: number
  failed_files: number
  broken_images: number
  text_chars: number
  links_only_after_script: number
}

export interface BrowserCheck {
  pages: BrowserPageRow[]
  skipped: { page: string; reason: string }[]
  js_links: string[]
  js_links_total: number
  seconds: number
}

export interface SafeCoverage {
  discovered: number
  crawled: number
  read_ok: number
  failed: number
  pending: number
  skipped: number
  skipped_robots: number
  skipped_other: number
  duplicate: number
  js_required: number
  auth_blocked: number
  percent: number
  complete: boolean
  why_not_complete: string | null
}

export interface SafeCrawl {
  coverage?: SafeCoverage
  requested_pages: number
  pages_crawled: number
  stopped_by: string | null
  queue_left: number
  robots: { found: boolean; note?: string | null; sitemaps: string[] }
  sitemap_urls: number
  skipped: { url: string; reason: string }[]
  links_checked: number
  external_links_seen: number
  external_links?: { checked: number; broken: number; unverified: number }
  structured_data?: { types: Record<string, number> }
  js_files_read: number
  errors: { url: string; status: number | null; error: string | null }[]
}

export interface SafePageRow {
  url: string
  status: number | null
  title: string | null
  depth: number
  found_on: string | null
  ttfb_ms: number | null
  total_ms: number | null
  html_kb: number
  words: number | null
  reading_ease: number | null
  forms: number | null
  ok: boolean
  error: string | null
}

export interface SafeScanReport {
  report_version: string
  url: string
  final_url: string | null
  checked_at: string
  duration_ms: number
  status: 'completed' | 'unreachable'
  error: string | null
  page: { status_code: number | null; title: string | null; content_type: string | null; redirects: { url: string; status: number | null; location: string | null }[]; truncated: boolean; forms: number | null; external_links: number | null }
  tls: { verified: boolean; verify_error?: string | null; protocol?: string | null; issuer?: string | null; subject_cn?: string | null; not_after?: string; days_left?: number; names?: string[] } | null
  domain: { checked: boolean; reason?: string; registered?: string | null; age_days?: number | null; queried?: string }
  reputation: { checked: boolean; reason?: string; listed?: boolean; threats?: string[] }
  measurements: Record<string, unknown>
  findings: SafeFinding[]
  summary: { level: SafeScanLevel; text: string; trust_score: number; counts: Record<string, Record<string, number>>; rule: string }
  not_checked: { check: string; reason: string | null }[]
  limitations: string[]
  third_parties: string[]
  design?: DesignReview
  browser?: BrowserCheck
  verification?: SafeVerificationSummary
  /** The AI agent crew's result (Planner, Investigator, Skeptic, Reporter), when it ran. */
  crew?: CrewResult
  technology?: SafeTechnology | null
  crawl?: SafeCrawl | null
  pages?: SafePageRow[]
  agents?: SafeAgent[]
  /** What each stage of the ONE scan did (completed, skipped with the reason, or failed with the reason). */
  pipeline?: PipelineStage[]
  crawl_job?: CrawlJobInfo
  visitor_safety?: VisitorSafety
  /** Result of the authorized part (orchestrator + A1, A5, A2, A3, A4), present only when it ran. */
  deep?: DeepSection
  authorized?: boolean
  /** A6 repair + A7 verification results (only when source code was given and the agents found confirmed defects). */
  fixes?: LiveFixes
  repairs?: { results: RepairOutcome[]; skipped: { finding: string; reason: string }[]; note: string }
  /** Added in the browser after the pictures are made; never part of what is stored. */
  evidence?: SecurityEvidence
}

export interface SafeTechItem { name: string; category: string; version: string | null; how: string; note: string | null }
export interface SafeTechnology {
  items: SafeTechItem[]
  structure: { html_version: string; headings?: number; links?: number; images?: number; forms?: number; form_fields?: number; scripts?: number; stylesheets?: number; embedded_frames?: number; language?: string | null }
  note: string
}

export interface DesignFinding {
  title: string
  severity: SafeSeverity | 'critical'
  class: 'measurable_defect' | 'heuristic_recommendation' | 'uncertain'
  check_id: string
  rule: string
  rule_source: string
  viewports: string[]
  page: string
  detail: string
  selector: string
  /** Visible text of up to three affected elements (plain words, not code). */
  examples?: string[]
  /** How many elements the measurement listed (at most 6). */
  affected?: number
  fix: string | null
  heuristics: string[]
}

/** Simple Scan design/usability section: the A2 agent in read-only mode (page loads at 3 screen sizes; no clicks, typing or submits). */
export interface DesignShot {
  image: string
  boxes: number
  viewport: string
}

export interface DesignReview {
  status: 'completed' | 'failed' | 'cancelled'
  error: string | null
  seconds: number | null
  pages: { url: string; title: string | null; viewports: Record<string, { ok: boolean; error: string | null }> }[]
  counts: Record<string, number>
  findings: DesignFinding[]
  blocked_requests: number
  requests_made: number
  limitations: string[]
  disclaimer: string | null
  vision: { status: string }
  /** Same order as `findings`; present only in the response of the run that made them (never stored). */
  shots?: (DesignShot | null)[]
}

export interface SafeScanSummary {
  id: string
  url: string
  final_url: string | null
  status: 'completed' | 'unreachable'
  level: SafeScanLevel | null
  created_at: string
}

export interface SafeScan extends SafeScanSummary {
  report: SafeScanReport
}

export interface VisitorQuestion {
  id: 'in_transit' | 'third_parties' | 'session' | 'legitimate'
  question: string
  status: 'ok' | 'concern' | 'attention'
  summary: string
  items: { finding_id: string; title: string; severity: string; source: string; pages: string[] }[]
}

/** "Is my data safe on this site?": the visitor's view, built from the scan's findings. */
export interface VisitorSafety {
  verdict: 'ok' | 'concern' | 'attention'
  questions: VisitorQuestion[]
  asks_for: string[]
  a3: { ran: boolean; state: string | null; detail: string | null }
  note: string
}
