import type {
  AgentsRunResponse, AuditLogEntry, AuditVerify, Backend, BreakGlassRecord, CatalogResponse, LeakReport,
  LoginResponse, Outcome, PolicyDoc, QueryResponse,
} from './types'

/** Defaults to the Vite dev proxy (/api -> http://127.0.0.1:8000). Override with VITE_API_BASE. */
export const API_BASE: string = (import.meta.env.VITE_API_BASE as string | undefined) ?? '/api'
export const API_DISPLAY =
  (import.meta.env.VITE_API_BASE as string | undefined) ||
  (typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:8000')

async function call<T>(
  path: string,
  opts: { method?: 'GET' | 'POST'; token?: string | null; body?: unknown; base?: string } = {},
): Promise<Outcome<T>> {
  const headers: Record<string, string> = {}
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
  if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`
  try {
    const res = await fetch(`${opts.base ?? API_BASE}${path}`, {
      method: opts.method ?? 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    })
    const text = await res.text()
    let json: unknown = null
    try { json = text ? JSON.parse(text) : null } catch { /* non-JSON error body */ }
    if (!res.ok) {
      const msg = (json as { error?: string } | null)?.error
      return { ok: false, status: res.status, error: msg ?? `Gateway returned HTTP ${res.status}${text ? '' : ' (empty body)'}` }
    }
    return { ok: true, data: json as T }
  } catch (e) {
    return { ok: false, status: 0, error: `Cannot reach API at ${API_DISPLAY} — is uvicorn running? (${(e as Error).message})` }
  }
}

export const api = {
  health: () => call<{ status: string; service: string }>('/health'),
  akshayLogin: (username: string, password: string) =>
    call<{ access_token: string; token_type: string; username: string; role: string }>('/auth/akshay', {
      method: 'POST',
      body: { username, password },
    }),
  akshayVerify: (token: string) =>
    call<{ authenticated: boolean; username: string; role: string }>('/auth/akshay/verify', { token }),
  login: (username: string, branch?: string, ownerToken?: string | null) =>
    call<LoginResponse>('/auth/login', { method: 'POST', token: ownerToken, body: { username, branch: branch || null } }),
  query: (token: string, sql: string, backend: Backend, branch?: string) =>
    call<QueryResponse>('/query', { method: 'POST', token, body: { sql, backend, ...(branch ? { branch } : {}) } }),
  breakGlass: (token: string, body: { ticket_id: string; reason: string; ttl_minutes: number; target_user?: string }) =>
    call<BreakGlassRecord>('/break-glass', { method: 'POST', token, body }),
  breakGlassRevoke: (token: string, targetUser?: string) =>
    call<{ revoked: boolean; user: string }>('/break-glass/revoke', {
      method: 'POST',
      token,
      body: targetUser ? { target_user: targetUser } : undefined,
    }),
  catalog: (backend: Backend, token?: string | null) =>
    call<CatalogResponse>(`/catalog?backend=${backend}`, { token }),
  rescanCatalog: (token: string, backend: Backend) =>
    call<{ tables_scanned: number; backend: Backend; unscanned_alarms: string[] }>(`/catalog/rescan?backend=${backend}`, { method: 'POST', token }),
  overrideCatalog: (token: string, body: { table: string; column: string; tag: string; sub_type: string; reason: string }) =>
    call<{ updated: boolean; table: string; column: string; tag: string; sub_type: string }>('/catalog/override', { method: 'POST', token, body }),
  leakScore: (backend: Backend, limit: number, token?: string | null) =>
    call<LeakReport>(`/leak-score?backend=${backend}&limit=${limit}`, { token }),
  auditVerify: (token?: string | null) => call<AuditVerify>('/audit/verify', { token }),
  auditLogs: (limit = 25, token?: string | null) =>
    call<{ entries: AuditLogEntry[] }>(`/audit/logs?limit=${limit}`, { token }),
  agentsRun: (backend: Backend, limit = 10, token?: string | null) =>
    call<AgentsRunResponse>(`/agents/run?backend=${backend}&limit=${limit}`, { token }),
  policy: (token?: string | null) => call<PolicyDoc>('/policy', { token }),
  updatePolicy: (token: string, body: { role: string; tag: string; action: string }) =>
    call<{ updated: boolean; role: string; tag: string; action: string }>('/policy/update', { method: 'POST', token, body }),
}
