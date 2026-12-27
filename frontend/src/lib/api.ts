import type {
  AndroidWorkers,
  ApkUploadResult,
  AuditEntry,
  Authorization,
  AuthorizationCreate,
  Capabilities,
  EvidenceUrl,
  Experiment,
  Finding,
  FindingCategory,
  Me,
  PerformanceReport,
  Project,
  ProjectCreate,
  Repair,
  RepairHistoryRow,
  RepairReadiness,
  RepairStartBody,
  SafeJob,
  PageView,
  AiCodeSuggestion,
  SafeScan,
  CrewState,
  SecurityEvidence,
  SafeScanSummary,
  Scan,
  ScanCreate,
  ScanCreateResponse,
  ScanEvent,
  Settings,
  ValidationEntry,
} from '../types/api'
import { supabase } from './supabase'

export class ApiError extends Error {
  status: number
  detail: string
  constructor(status: number, detail: string) {
    super(detail)
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
  }
}

export interface ApiDeps {
  baseUrl: string
  getToken: () => Promise<string | null>
  onUnauthorized: () => void | Promise<void>
  fetchImpl?: typeof fetch
}

function detailFrom(body: unknown, fallback: string): string {
  const d = (body as { detail?: unknown } | null)?.detail
  if (typeof d === 'string' && d) return d
  if (Array.isArray(d)) {
    const msgs = d
      .map((x) => (typeof x === 'string' ? x : (x as { msg?: string })?.msg))
      .filter((x): x is string => Boolean(x))
    if (msgs.length) return msgs.join('; ')
  }
  return fallback
}

type Query = Record<string, string | number | undefined | null>

export function createApiClient(deps: ApiDeps) {
  const doFetch: typeof fetch = (...a) => (deps.fetchImpl ?? fetch)(...a)
  const root = `${deps.baseUrl.replace(/\/+$/, '')}/api/v1`

  async function raw(method: string, path: string, opts: { query?: Query; json?: unknown; form?: FormData } = {}) {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(opts.query ?? {})) if (v !== undefined && v !== null && v !== '') qs.set(k, String(v))
    const url = `${root}${path}${qs.size ? `?${qs}` : ''}`
    const headers: Record<string, string> = { Accept: 'application/json' }
    const token = await deps.getToken()
    if (token) headers.Authorization = `Bearer ${token}`
    let body: BodyInit | undefined
    if (opts.form) body = opts.form
    else if (opts.json !== undefined) {
      headers['Content-Type'] = 'application/json'
      body = JSON.stringify(opts.json)
    }
    let res: Response
    try {
      res = await doFetch(url, { method, headers, body })
    } catch (e) {
      throw new ApiError(0, `Network error: cannot reach the Auto Detect & Fix API (${e instanceof Error ? e.message : 'unknown'})`)
    }
    if (!res.ok) {
      const parsed: unknown = await res.json().catch(() => null)
      if (res.status === 401) await deps.onUnauthorized()
      throw new ApiError(res.status, detailFrom(parsed, `Request failed with status ${res.status}`))
    }
    return res
  }

  async function json<T>(method: string, path: string, opts: { query?: Query; json?: unknown; form?: FormData } = {}): Promise<T> {
    const res = await raw(method, path, opts)
    if (res.status === 204) return undefined as T
    const text = await res.text()
    return (text ? JSON.parse(text) : undefined) as T
  }

  const get = <T>(path: string, query?: Query) => json<T>('GET', path, { query })

  return {
    // identity
    getMe: () => get<Me>('/me'),
    updateMe: (display_name: string) => json<Me>('PATCH', '/me', { json: { display_name } }),
    getCapabilities: () => get<Capabilities>('/capabilities'),
    // projects
    listProjects: () => get<Project[]>('/projects'),
    createProject: (b: ProjectCreate) => json<Project>('POST', '/projects', { json: b }),
    deleteProject: (id: string) => json<void>('DELETE', `/projects/${id}`),
    listAuthorizations: (id: string) => get<Authorization[]>(`/projects/${id}/authorizations`),
    createAuthorization: (id: string, b: AuthorizationCreate) =>
      json<Authorization>('POST', `/projects/${id}/authorizations`, { json: b }),
    uploadApk: (file: File, attestation: boolean) => {
      const form = new FormData()
      form.append('file', file)
      form.append('attestation', attestation ? 'true' : 'false')
      return json<ApkUploadResult>('POST', '/apks', { form })
    },
    // scans
    createScan: (b: ScanCreate) => json<ScanCreateResponse>('POST', '/scans', { json: b }),
    listScans: (project_id?: string) => get<Scan[]>('/scans', { project_id }),
    getScan: (id: string) => get<Scan>(`/scans/${id}`),
    cancelScan: (id: string) => json<unknown>('POST', `/scans/${id}/cancel`),
    deleteScan: (id: string) => json<void>('DELETE', `/scans/${id}`),
    getEvents: (id: string, after = 0) => get<ScanEvent[]>(`/scans/${id}/events`, { after }),
    // results
    getFindings: (id: string, category?: FindingCategory) => get<Finding[]>(`/scans/${id}/findings`, { category }),
    getFinding: (id: string) => get<Finding>(`/findings/${id}`),
    getEvidenceUrl: (id: string) => get<EvidenceUrl>(`/evidence/${id}/url`),
    getValidation: (id: string) => get<ValidationEntry[]>(`/scans/${id}/validation`),
    getPerformance: (id: string) => get<PerformanceReport | null>(`/scans/${id}/performance`),
    downloadReport: async (id: string, kind: 'json' | 'pdf'): Promise<Blob> => {
      const res = await raw('GET', `/scans/${id}/report.${kind}`)
      return res.blob()
    },
    // repairs
    getRepairs: (id: string) => get<Repair[]>(`/scans/${id}/repairs`),
    createRepair: (findingId: string, body?: RepairStartBody) =>
      body ? json<Repair>('POST', `/findings/${findingId}/repairs`, { json: body }) : json<Repair>('POST', `/findings/${findingId}/repairs`),
    verifyRepair: (id: string) => json<Repair>('POST', `/repairs/${id}/verify`),
    discardRepair: (id: string) => json<Repair>('POST', `/repairs/${id}/discard`),
    repairHistory: () => json<RepairHistoryRow[]>('GET', '/repairs'),
    repairReadiness: (scanId: string) => json<RepairReadiness>('GET', `/scans/${scanId}/repair-readiness`),
    cancelRepair: (id: string) => json<Repair>('POST', `/repairs/${id}/cancel`),
    publishRepairBranch: (id: string) => json<Repair>('POST', `/repairs/${id}/publish-branch`),
    openRepairPullRequest: (id: string) => json<Repair>('POST', `/repairs/${id}/pull-request`),
    approveRepair: (id: string, approve: boolean, security_change_approved?: boolean) =>
      json<unknown>('POST', `/repairs/${id}/approve`, {
        json: security_change_approved === undefined ? { approve } : { approve, security_change_approved },
      }),
    // safe scan (any public URL, read-only)
    createSafeScan: (url: string) => json<SafeScan>('POST', '/safe-scans', { json: { url } }),
    listSafeScans: () => get<SafeScanSummary[]>('/safe-scans'),
    getSafeScan: (id: string) => get<SafeScan>(`/safe-scans/${id}`),
    designReviewSafeScan: (id: string) => json<SafeScan>('POST', `/safe-scans/${id}/design-review`),
    browserCheckSafeScan: (id: string) => json<SafeScan>('POST', `/safe-scans/${id}/browser-check`),
    verifySafeScan: (id: string) => json<SafeScan>('POST', `/safe-scans/${id}/verify`),
    startCrewSafeScan: (id: string) => json<CrewState>('POST', `/safe-scans/${id}/agents`),
    getCrewSafeScan: (id: string, since = 0) => get<CrewState>(`/safe-scans/${id}/agents`, { since }),
    cancelCrewSafeScan: (id: string) => json<{ ok: boolean }>('POST', `/safe-scans/${id}/agents/cancel`),
    codeSuggestionSafeScan: (id: string, findingId: string) => json<AiCodeSuggestion>('POST', `/safe-scans/${id}/findings/${encodeURIComponent(findingId)}/code-suggestion`),
    pageViewSafeScan: (id: string, page: string, viewport: string) => json<PageView>('POST', `/safe-scans/${id}/page-view`, { json: { page, viewport } }),
    startUnifiedScan: (url: string) =>
      json<SafeJob>('POST', '/safe-scans/unified', { json: { url } }),
    resumeCrawl: (crawlId: string) => json<SafeJob>('POST', `/safe-scans/crawls/${crawlId}/resume`),
    startSafeScanJob: (url: string) => json<SafeJob>('POST', '/safe-scans/jobs', { json: { url } }),
    getSafeScanJob: (id: string) => get<SafeJob>(`/safe-scans/jobs/${id}`),
    cancelSafeScanJob: (id: string) => json<SafeJob>('POST', `/safe-scans/jobs/${id}/cancel`),
    securityEvidenceSafeScan: (id: string) => json<SecurityEvidence>('POST', `/safe-scans/${id}/evidence`),
    safeScanReportPdf: async (html: string): Promise<Blob> => (await raw('POST', '/safe-scans/report-pdf', { json: { html } })).blob(),
    deleteSafeScan: (id: string) => json<void>('DELETE', `/safe-scans/${id}`),
    // misc
    getAndroidWorkers: () => get<AndroidWorkers>('/android/workers'),
    getExperiments: () => get<Experiment[]>('/research/experiments'),
    getAudit: (limit = 50) => get<AuditEntry[]>('/audit', { limit }),
    getSettings: () => get<Settings>('/settings'),
    updateSettings: (retention_days: number) => json<Settings>('PATCH', '/settings', { json: { retention_days } }),
  }
}

export type ApiClient = ReturnType<typeof createApiClient>

export const API_URL: string = (import.meta.env.VITE_API_URL as string | undefined) ?? 'http://localhost:8000'

export const api: ApiClient = createApiClient({
  baseUrl: API_URL,
  getToken: async () => {
    const { data } = await supabase.auth.getSession()
    return data.session?.access_token ?? null
  },
  onUnauthorized: async () => {
    await supabase.auth.signOut().catch(() => undefined)
  },
})

export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : 'Unexpected error'
}
