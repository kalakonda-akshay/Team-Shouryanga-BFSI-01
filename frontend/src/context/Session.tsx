import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { api } from '../lib/api'
import { DEMO_USERS } from '../lib/config'
import type { Backend, BreakGlassRecord, CatalogResponse, LoginResponse, Outcome, QueryResponse, Role } from '../lib/types'

type LoginState = 'loading' | 'ok' | 'error'

interface SessionValue {
  username: string
  setUsername: (u: string) => void
  backend: Backend
  setBackend: (b: Backend) => void
  branch: string
  setBranch: (b: string) => void
  /** Role from the live /auth/login response (JWT claim). */
  role: Role | null
  /** Role actually applied by the gateway (Admin while a break-glass grant is active). */
  effectiveRole: Role | null
  token: string | null
  ownerToken: string | null
  hasToken: boolean
  loginState: LoginState
  loginError: string | null
  health: 'checking' | 'online' | 'offline'
  breakGlass: BreakGlassRecord | null
  breakGlassRemaining: number
  grantBreakGlass: (b: { ticket_id: string; reason: string; ttl_minutes: number }) => Promise<Outcome<BreakGlassRecord>>
  revokeBreakGlass: () => Promise<void>
  endBreakGlassLocal: () => void
  runQuery: (sql: string) => Promise<Outcome<QueryResponse>>
  /** Stateless login for another identity (compare / red-team); never replaces the session token. */
  loginAs: (username: string) => Promise<Outcome<LoginResponse>>
  /** Run a query as another identity without touching the session. */
  queryAs: (username: string, sql: string) => Promise<Outcome<QueryResponse>>
  catalog: CatalogResponse | null
  catalogError: string | null
  alarms: string[]
  refreshCatalog: () => Promise<void>
  rescanCatalog: () => Promise<Outcome<{ tables_scanned: number; backend: Backend; unscanned_alarms: string[] }>>
  agentStatus: 'ok' | 'warning' | 'alert' | null
  setAgentStatus: (s: 'ok' | 'warning' | 'alert' | null) => void
  watchdogOn: boolean
  setWatchdogOn: (v: boolean) => void
}

const Ctx = createContext<SessionValue | null>(null)

export function useSession(): SessionValue {
  const v = useContext(Ctx)
  if (!v) throw new Error('SessionProvider missing')
  return v
}

export function SessionProvider({ children, ownerToken = null }: { children: ReactNode; ownerToken?: string | null }) {
  const [username, setUsername] = useState<string>(DEMO_USERS[0])
  const [backend, setBackend] = useState<Backend>('sqlite')
  const [branch, setBranch] = useState('')
  const [debouncedBranch, setDebouncedBranch] = useState('')
  const [role, setRole] = useState<Role | null>(null)
  const [loginState, setLoginState] = useState<LoginState>('loading')
  const [loginError, setLoginError] = useState<string | null>(null)
  const [health, setHealth] = useState<'checking' | 'online' | 'offline'>('checking')
  const [breakGlass, setBreakGlass] = useState<BreakGlassRecord | null>(null)
  const [now, setNow] = useState(() => Date.now())
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null)
  const [catalogError, setCatalogError] = useState<string | null>(null)
  const [agentStatus, setAgentStatus] = useState<'ok' | 'warning' | 'alert' | null>(null)
  const [watchdogOn, setWatchdogOn] = useState(false)

  // JWT lives in a ref/state only — in memory, never localStorage/sessionStorage/cookies.
  const tokenRef = useRef<string | null>(null)
  const [token, setToken] = useState<string | null>(null)
  const [hasToken, setHasToken] = useState(false)

  useEffect(() => {
    const t = setTimeout(() => setDebouncedBranch(branch.trim()), 400)
    return () => clearTimeout(t)
  }, [branch])

  // (Re)authenticate whenever the identity or the branch scope changes.
  useEffect(() => {
    let cancelled = false
    const u = username.trim()
    tokenRef.current = null
    setToken(null)
    setHasToken(false)
    setRole(null)
    if (!u) { setLoginState('error'); setLoginError('Enter a username.'); return }
    setLoginState('loading')
    setLoginError(null)
    api.login(u, debouncedBranch || undefined, ownerToken).then((r) => {
      if (cancelled) return
      if (r.ok) {
        tokenRef.current = r.data.access_token
        setToken(r.data.access_token)
        setHasToken(true)
        setRole(r.data.role)
        setLoginState('ok')
      } else {
        setLoginState('error')
        setLoginError(r.error)
      }
    })
    return () => { cancelled = true }
  }, [username, debouncedBranch, ownerToken])

  // Gateway health.
  useEffect(() => {
    let alive = true
    const ping = () => api.health().then((r) => alive && setHealth(r.ok ? 'online' : 'offline'))
    ping()
    const id = setInterval(ping, 15000)
    return () => { alive = false; clearInterval(id) }
  }, [])

  // Break-glass countdown.
  useEffect(() => {
    if (!breakGlass) return
    const id = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(id)
  }, [breakGlass])
  const breakGlassRemaining = breakGlass ? Math.max(0, Math.floor((Date.parse(breakGlass.expires_at) - now) / 1000)) : 0
  useEffect(() => {
    if (breakGlass && Date.parse(breakGlass.expires_at) <= now) setBreakGlass(null)
  }, [breakGlass, now])

  const bgActive = !!breakGlass && breakGlass.user === username.trim() && breakGlassRemaining > 0
  const effectiveRole: Role | null = bgActive ? 'Admin' : role

  const refreshCatalog = useCallback(async () => {
    if (!tokenRef.current) return
    const r = await api.catalog(backend, tokenRef.current)
    if (r.ok) { setCatalog(r.data); setCatalogError(null) } else { setCatalogError(r.error) }
  }, [backend])

  // Catalog + New Column Alarm: load on backend/token ready, poll every 30 s.
  useEffect(() => {
    if (!token) return
    setCatalog(null)
    refreshCatalog()
    const id = setInterval(refreshCatalog, 30000)
    return () => clearInterval(id)
  }, [refreshCatalog, token])

  const runQuery = useCallback(
    async (sql: string): Promise<Outcome<QueryResponse>> => {
      if (!tokenRef.current) return { ok: false, status: 401, error: 'No active JWT — login failed or still in progress.' }
      return api.query(tokenRef.current, sql, backend, debouncedBranch || undefined)
    },
    [backend, debouncedBranch],
  )

  const loginAs = useCallback(
    (u: string) => api.login(u, debouncedBranch || undefined, ownerToken),
    [debouncedBranch, ownerToken],
  )

  const queryAs = useCallback(
    async (u: string, sql: string): Promise<Outcome<QueryResponse>> => {
      const l = await api.login(u, debouncedBranch || undefined, ownerToken)
      if (!l.ok) return { ok: false, status: l.status, error: `Login as ${u} failed: ${l.error}` }
      return api.query(l.data.access_token, sql, backend, debouncedBranch || undefined)
    },
    [backend, debouncedBranch, ownerToken],
  )

  const grantBreakGlass = useCallback(
    async (b: { ticket_id: string; reason: string; ttl_minutes: number }) => {
      const authTok = ownerToken ?? tokenRef.current
      if (!authTok) return { ok: false as const, status: 401, error: 'No active Owner/Admin JWT.' }
      const r = await api.breakGlass(authTok, { ...b, target_user: username.trim() })
      if (r.ok) { setNow(Date.now()); setBreakGlass(r.data) }
      return r
    },
    [ownerToken, username],
  )

  const revokeBreakGlass = useCallback(async () => {
    const authTok = ownerToken ?? tokenRef.current
    if (authTok) await api.breakGlassRevoke(authTok, username.trim())
    setBreakGlass(null)
  }, [ownerToken, username])

  const rescanCatalog = useCallback(async () => {
    const authTok = ownerToken ?? tokenRef.current
    if (!authTok) return { ok: false as const, status: 401, error: 'No active Owner/Admin JWT.' }
    const r = await api.rescanCatalog(authTok, backend)
    if (r.ok) await refreshCatalog()
    return r
  }, [ownerToken, backend, refreshCatalog])

  // Agent Watchdog: optional 30s background poll when enabled.
  useEffect(() => {
    if (!watchdogOn || !token) return
    const tick = () => {
      if (!tokenRef.current) return
      api.agentsRun(backend, 5, tokenRef.current).then((r) => {
        if (r.ok) setAgentStatus(r.data.overall_status)
      })
    }
    tick()
    const id = setInterval(tick, 30000)
    return () => clearInterval(id)
  }, [watchdogOn, backend, token])

  const value = useMemo<SessionValue>(
    () => ({
      username, setUsername, backend, setBackend, branch, setBranch,
      role, effectiveRole, token, ownerToken, hasToken, loginState, loginError, health,
      breakGlass: bgActive ? breakGlass : null,
      breakGlassRemaining: bgActive ? breakGlassRemaining : 0,
      grantBreakGlass, revokeBreakGlass, endBreakGlassLocal: () => setBreakGlass(null),
      runQuery, loginAs, queryAs,
      catalog, catalogError, alarms: catalog?.unscanned_alarms ?? [], refreshCatalog, rescanCatalog,
      agentStatus, setAgentStatus, watchdogOn, setWatchdogOn,
    }),
    [username, backend, branch, role, effectiveRole, token, ownerToken, hasToken, loginState, loginError, health, breakGlass, bgActive,
      breakGlassRemaining, grantBreakGlass, revokeBreakGlass, runQuery, loginAs, queryAs, catalog, catalogError, refreshCatalog, rescanCatalog,
      agentStatus, watchdogOn],
  )

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}
