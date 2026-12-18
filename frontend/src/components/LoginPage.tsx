import { useState, type FormEvent } from 'react'
import { Landmark, Lock, ShieldCheck, User } from 'lucide-react'
import { api } from '../lib/api'
import { Spinner } from './ui'

export function LoginPage({ onSuccess }: { onSuccess: (token: string) => void }) {
  const [username, setUsername] = useState('akshay')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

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

  return (
    <div className="flex min-h-screen items-center justify-center bg-navy-950 px-4 text-slate-200">
      <div className="w-full max-w-md overflow-hidden rounded-xl border border-white/10 bg-navy-900 shadow-2xl">
        <div className="flex items-center gap-3 border-b border-white/10 px-6 py-5">
          <div className="flex h-10 w-10 items-center justify-center rounded bg-saffron-500">
            <Landmark className="h-5 w-5 text-navy-950" strokeWidth={2.4} />
          </div>
          <div>
            <h1 className="text-[16px] font-semibold text-white">Saffron Bank · SQL Masking Gateway</h1>
            <p className="text-[11.5px] text-saffron-400">Owner Authentication · Restricted to akshay</p>
          </div>
        </div>

        <form onSubmit={submit} className="space-y-4 p-6">
          <div>
            <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Username
            </label>
            <div className="relative">
              <User className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <input
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="akshay"
                className="w-full rounded border border-white/15 bg-navy-950 py-2 pl-9 pr-3 font-mono text-[13px] text-white placeholder-slate-500 focus:border-saffron-500 focus:outline-none"
                required
              />
            </div>
          </div>

          <div>
            <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Password
            </label>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter AKSHAY_PASSWORD"
                className="w-full rounded border border-white/15 bg-navy-950 py-2 pl-9 pr-3 font-mono text-[13px] text-white placeholder-slate-500 focus:border-saffron-500 focus:outline-none"
                required
              />
            </div>
          </div>

          {error && (
            <div role="alert" className="rounded border border-red-500/40 bg-red-500/10 px-3 py-2 text-[12px] text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={busy || !username.trim() || !password}
            className="flex w-full items-center justify-center gap-2 rounded bg-saffron-500 px-4 py-2.5 text-[13px] font-semibold text-navy-950 transition-colors hover:bg-saffron-400 disabled:opacity-50"
          >
            {busy ? <Spinner className="h-4 w-4" /> : <ShieldCheck className="h-4 w-4" />}
            {busy ? 'Verifying with gateway…' : 'Sign in as akshay'}
          </button>

          <p className="text-center text-[11px] leading-relaxed text-slate-500">
            Verified server-side via <span className="font-mono text-slate-400">POST /api/auth/akshay</span> with HS256 JWT &amp; constant-time digest comparison.
          </p>
        </form>
      </div>
    </div>
  )
}
