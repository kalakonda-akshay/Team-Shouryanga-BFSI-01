import { useEffect, useState, type FormEvent } from 'react'
import { Eye, EyeOff, KeyRound, Landmark, Lock, ShieldCheck, User } from 'lucide-react'
import { api, API_DISPLAY } from '../lib/api'
import { Spinner } from './ui'

const GUARANTEES = [
  ['In-Query AST Masking', 'Rewrites base tables into masked subqueries before WHERE, JOIN, or GROUP BY executes.'],
  ['Zero Raw PII in Logs', 'Literals are stripped and every query is chained via SHA-256 in audit_logs/audit.jsonl.'],
  ['4 Autonomous Agents', 'Discovery, Policy Steward, Red-Team, and Audit Watcher run deterministically on-prem.'],
] as const

export function LoginPage({ onSuccess }: { onSuccess: (token: string) => void }) {
  const [username, setUsername] = useState('akshay')
  const [password, setPassword] = useState('')
  const [showPw, setShowPw] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [health, setHealth] = useState<'checking' | 'online' | 'offline'>('checking')

  useEffect(() => {
    api.health().then((r) => setHealth(r.ok ? 'online' : 'offline'))
  }, [])

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (busy || !username.trim() || !password) return
    setBusy(true)
    setError(null)
    const res = await api.akshayLogin(username.trim(), password)
    setBusy(false)
    if (res.ok) {
      onSuccess(res.data.access_token)
    } else {
      setError(res.error)
    }
  }

  const hs =
    health === 'online'
      ? ['bg-emerald-500', 'Gateway online']
      : health === 'offline'
        ? ['bg-red-500', 'Gateway unreachable']
        : ['bg-slate-500 animate-pulse', 'Checking gateway…']

  return (
    <div className="grid min-h-screen bg-slate-50 lg:grid-cols-[400px_1fr]">
      {/* Left Institutional Navy Rail (matches Sidebar.tsx) */}
      <aside className="flex flex-col justify-between bg-navy-950 p-6 text-slate-300 lg:p-8">
        <div>
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-[3px] bg-saffron-500">
              <Landmark className="h-[19px] w-[19px] text-navy-950" strokeWidth={2.4} />
            </div>
            <div className="leading-none">
              <div className="text-[15px] font-semibold tracking-[-0.01em] text-white">Saffron Bank</div>
              <div className="mt-1 text-[10px] font-medium uppercase tracking-[0.12em] text-saffron-400">
                SQL Masking Gateway
              </div>
            </div>
          </div>

          <div className="mt-8 border-t border-white/[0.06] pt-6">
            <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
              BFSI-01 Security Architecture
            </div>
            <h2 className="mt-2 text-[18px] font-semibold leading-snug tracking-[-0.01em] text-white">
              Zero-trust SQL access for banking analytics &amp; support.
            </h2>

            <ul className="mt-6 space-y-4">
              {GUARANTEES.map(([title, desc]) => (
                <li key={title} className="rounded border border-white/[0.06] bg-white/[0.02] p-3">
                  <div className="flex items-center gap-2 text-[12px] font-semibold text-white">
                    <span className="h-1.5 w-1.5 rounded-full bg-saffron-500" />
                    {title}
                  </div>
                  <p className="mt-1 text-[11.5px] leading-relaxed text-slate-400">{desc}</p>
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div className="mt-8 border-t border-white/[0.06] pt-4">
          <div className="flex items-center gap-2 text-[11.5px] font-medium text-slate-300">
            <span className={`h-1.5 w-1.5 rounded-full ${hs[0]}`} /> {hs[1]}
          </div>
          <div className="mt-1 truncate font-mono text-[10.5px] text-slate-500" title={API_DISPLAY}>
            {API_DISPLAY}
          </div>
          <div className="mt-2.5 text-[10px] text-slate-500">
            ZENITH 2K26 · BFSI-01 · Team Shouryanga
          </div>
        </div>
      </aside>

      {/* Right Clean Banking Sign-In Surface */}
      <main className="flex items-center justify-center px-4 py-10">
        <div className="w-full max-w-[420px]">
          <div className="card relative overflow-hidden">
            <span className="absolute inset-x-0 top-0 h-[3px] bg-saffron-500" />

            <div className="border-b border-slate-200 bg-slate-50/70 px-6 py-4">
              <div className="flex items-center justify-between gap-2">
                <h1 className="text-[16px] font-semibold tracking-[-0.01em] text-slate-900">
                  Owner Console Sign-In
                </h1>
                <span className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-amber-800">
                  <KeyRound className="h-3 w-3" /> akshay only
                </span>
              </div>
              <p className="mt-1 text-[12px] text-slate-500">
                Authenticate with the gateway to unlock the Saffron Bank masking workbench.
              </p>
            </div>

            <form onSubmit={submit} className="space-y-4 p-6">
              <div>
                <label htmlFor="owner-user" className="label mb-1.5 block">
                  Username
                </label>
                <div className="relative">
                  <User className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-slate-400" />
                  <input
                    id="owner-user"
                    type="text"
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="akshay"
                    className="input !pl-8 font-mono"
                    required
                  />
                </div>
              </div>

              <div>
                <label htmlFor="owner-pass" className="label mb-1.5 block">
                  Password
                </label>
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-slate-400" />
                  <input
                    id="owner-pass"
                    type={showPw ? 'text' : 'password'}
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter owner password"
                    className="input !pl-8 !pr-9 font-mono"
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw((v) => !v)}
                    aria-label={showPw ? 'Hide password' : 'Show password'}
                    className="absolute right-2 top-1.5 rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                  >
                    {showPw ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>

              {error && (
                <div
                  role="alert"
                  className="rounded border border-red-300 border-l-[3px] border-l-red-600 bg-red-50 px-3 py-2 text-[12px] text-red-800"
                >
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={busy || !username.trim() || !password}
                className="btn-primary w-full py-2 text-[13px]"
              >
                {busy ? <Spinner className="h-4 w-4" /> : <ShieldCheck className="h-4 w-4" />}
                {busy ? 'Authenticating…' : 'Sign in as akshay'}
              </button>

              <div className="border-t border-slate-100 pt-3 text-center text-[11px] text-slate-500">
                Server-verified via <span className="font-mono text-slate-700">POST /api/auth/akshay</span> · HS256 JWT · Rate-limited
              </div>
            </form>
          </div>
        </div>
      </main>
    </div>
  )
}
