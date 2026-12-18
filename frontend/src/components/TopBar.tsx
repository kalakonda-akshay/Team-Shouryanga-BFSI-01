import { useState, type ReactNode } from 'react'
import { KeyRound, Menu, ShieldCheck, ShieldAlert, Siren, Timer, MapPin, User, Database } from 'lucide-react'
import { useSession } from '../context/Session'
import { DEMO_USERS } from '../lib/config'
import type { Backend } from '../lib/types'
import { RoleBadge, Spinner } from './ui'
import { BreakGlassModal } from './BreakGlassModal'

export function fmtClock(sec: number) {
  const m = Math.floor(sec / 60)
  const s = sec % 60
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

function Group({ label, children, className = '' }: { label: string; children: ReactNode; className?: string }) {
  return (
    <div className={`flex items-center gap-2 border-white/10 lg:border-l lg:pl-3 ${className}`}>
      <span className="text-[9.5px] font-semibold uppercase tracking-[0.12em] text-slate-500">{label}</span>
      {children}
    </div>
  )
}

export function TopBar({ onMenu }: { onMenu?: () => void }) {
  const s = useSession()
  const [modal, setModal] = useState(false)
  const isDemo = (DEMO_USERS as readonly string[]).includes(s.username)
  const [other, setOther] = useState(!isDemo)

  return (
    <>
      <header className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-white/5 bg-navy-900 px-4 py-2 text-slate-200 lg:min-h-[56px] lg:px-5">
        <button onClick={onMenu} aria-label="Open navigation" className="-ml-1 rounded p-1.5 text-slate-300 hover:bg-white/5 lg:hidden"><Menu className="h-5 w-5" /></button>

        {/* Identity */}
        <div className="flex items-center gap-2">
          <User className="h-3.5 w-3.5 text-slate-500" />
          <select
            aria-label="Acting user"
            className="hdr-input font-mono"
            value={other ? '__other' : s.username}
            onChange={(e) => {
              if (e.target.value === '__other') { setOther(true); return }
              setOther(false)
              s.setUsername(e.target.value)
            }}
          >
            {DEMO_USERS.map((u) => <option key={u} value={u}>{u}</option>)}
            <option value="__other">Other user…</option>
          </select>
          {other && (
            <input className="hdr-input w-36 font-mono" aria-label="Username" placeholder="username (users.csv)" value={s.username} onChange={(e) => s.setUsername(e.target.value)} />
          )}
        </div>

        {/* Session */}
        <Group label="Session">
          {s.loginState === 'loading' && (
            <span className="inline-flex items-center gap-1.5 rounded-sm border border-white/10 px-2 py-1 font-mono text-[11px] text-slate-400"><Spinner className="h-3 w-3" /> Authenticating</span>
          )}
          {s.loginState === 'ok' && (
            <span className="inline-flex items-center gap-1.5 rounded-sm border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 font-mono text-[11px] font-medium text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" /> HS256 JWT active
            </span>
          )}
          {s.loginState === 'error' && (
            <span title={s.loginError ?? ''} className="inline-flex max-w-[260px] items-center gap-1.5 rounded-sm border border-red-500/40 bg-red-500/10 px-2 py-1 font-mono text-[11px] font-medium text-red-300">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" /> <span className="truncate">{s.loginError}</span>
            </span>
          )}
          {s.role && (
            <span className="flex items-center gap-1.5">
              <RoleBadge onDark role={s.role} className={s.breakGlass ? 'opacity-50 line-through' : ''} />
              {s.breakGlass && <><span className="text-slate-500">→</span><RoleBadge onDark role="Admin" className="!bg-amber-500/15 !text-amber-300 !ring-amber-400/40" /></>}
            </span>
          )}
        </Group>

        {/* Data source */}
        <Group label="Source">
          <Database className="-mr-1 h-3.5 w-3.5 text-slate-500" />
          <div role="radiogroup" aria-label="Database backend" className="flex rounded border border-white/10 bg-navy-950/60 p-px">
            {(['sqlite', 'postgres', 'mysql'] as Backend[]).map((b) => {
              const disabled = b === 'mysql'
              return (
                <button key={b} role="radio" aria-checked={s.backend === b} disabled={disabled}
                  onClick={() => !disabled && s.setBackend(b)}
                  title={disabled ? 'MySQL 8.0 adapter ready (requires live MySQL server + PyMySQL)' : undefined}
                  className={`rounded-[2px] px-2.5 py-1 font-mono text-[11px] transition-colors ${disabled ? 'cursor-not-allowed text-slate-600 opacity-50' : s.backend === b ? 'bg-saffron-500 font-semibold text-navy-950' : 'text-slate-400 hover:bg-white/5 hover:text-white'}`}>
                  {b}
                </button>
              )
            })}
          </div>
        </Group>
        <Group label="Branch">
          <MapPin className="-mr-1 h-3.5 w-3.5 text-slate-500" />
          <input className="hdr-input w-24 font-mono uppercase" aria-label="Branch scope" placeholder="BR001" value={s.branch} onChange={(e) => s.setBranch(e.target.value.toUpperCase())} />
        </Group>

        {/* Privileged action */}
        <div className="ml-auto lg:border-l lg:border-white/10 lg:pl-3">
          <button onClick={() => setModal(true)} disabled={s.loginState !== 'ok' || !!s.breakGlass}
            title={s.breakGlass ? 'A break-glass grant is already active' : 'Request time-boxed Admin elevation (audited)'}
            className="btn border border-amber-400/50 bg-transparent text-amber-300 hover:border-amber-300 hover:bg-amber-400/10">
            <KeyRound className="h-3.5 w-3.5" /> Break-glass <span className="hidden 2xl:inline">· temp Admin</span>
          </button>
        </div>
      </header>

      {s.breakGlass && (
        <div role="status" className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-amber-300 bg-amber-50 px-4 py-1.5 text-[12px] text-amber-900 lg:px-5">
          <Timer className="h-4 w-4 text-amber-600" />
          <span className="font-semibold tracking-wide">BREAK-GLASS ACTIVE</span>
          <span>
            <b>{s.breakGlass.user}</b> elevated to <b>Admin</b> · ticket <span className="font-mono">{s.breakGlass.ticket_id}</span> · every query is audited
          </span>
          <span className="ml-auto flex items-center gap-2">
            <span className="rounded-sm bg-amber-600 px-2 py-0.5 font-mono text-[11.5px] font-semibold text-white tnum">{fmtClock(s.breakGlassRemaining)} left</span>
            <button onClick={s.revokeBreakGlass} className="rounded-sm border border-amber-700/40 bg-white px-2 py-0.5 text-[11px] font-semibold text-amber-900 hover:bg-amber-100">
              Revoke
            </button>
          </span>
        </div>
      )}

      {s.alarms.length > 0 && (
        <div role="alert" className="flex items-start gap-3 border-b border-red-300 bg-red-50 px-4 py-1.5 text-[12px] text-red-900 lg:px-5">
          <Siren className="mt-0.5 h-4 w-4 shrink-0 text-red-600" />
          <div className="min-w-0 flex-1">
            <span className="font-semibold tracking-wide">NEW COLUMN ALARM</span> — {s.alarms.length} unscanned column{s.alarms.length > 1 ? 's' : ''} detected in the live database
            ({s.backend}). They are auto-redacted for non-Admin roles until the scanner is re-run:{' '}
            <span className="font-mono">{s.alarms.join(', ')}</span>
          </div>
          {s.hasToken && (
            <button onClick={() => s.rescanCatalog()} className="shrink-0 rounded-sm bg-red-600 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-red-700">
              Rescan Now
            </button>
          )}
        </div>
      )}

      {modal && <BreakGlassModal onClose={() => setModal(false)} />}
    </>
  )
}
