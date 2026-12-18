import type { ReactNode } from 'react'
import { Lock, LockOpen, ShieldHalf } from 'lucide-react'
import type { Role, Tag } from '../lib/types'

const TAG_STYLE: Record<string, string> = {
  PII_HIGH: 'bg-red-50 text-red-700 ring-red-600/20',
  PII_MEDIUM: 'bg-amber-50 text-amber-800 ring-amber-600/25',
  FINANCIAL_CONFIDENTIAL: 'bg-navy-900/[0.06] text-navy-800 ring-navy-900/15',
  FREE_TEXT: 'bg-slate-100 text-slate-700 ring-slate-500/20',
  NONE: 'bg-white text-slate-500 ring-slate-300',
}

export function TagBadge({ tag, className = '' }: { tag: Tag | string; className?: string }) {
  return (
    <span className={`inline-flex items-center rounded-sm px-1.5 py-0.5 font-mono text-[10.5px] font-medium ring-1 ring-inset ${TAG_STYLE[tag] ?? TAG_STYLE.NONE} ${className}`}>
      {tag}
    </span>
  )
}

const ACTION_STYLE: Record<string, string> = {
  show: 'bg-emerald-50 text-emerald-700 ring-emerald-600/20',
  partial: 'bg-amber-50 text-amber-800 ring-amber-600/25',
  hash: 'bg-navy-900/[0.06] text-navy-800 ring-navy-900/15',
  band: 'bg-slate-100 text-slate-700 ring-slate-500/20',
  scrub: 'bg-slate-100 text-slate-700 ring-slate-500/20',
  redact: 'bg-red-50 text-red-700 ring-red-600/20',
}
export function ActionBadge({ action }: { action: string }) {
  return (
    <span className={`inline-flex items-center rounded-sm px-1.5 py-0.5 font-mono text-[10.5px] font-semibold uppercase ring-1 ring-inset ${ACTION_STYLE[action] ?? ACTION_STYLE.redact}`}>
      {action}
    </span>
  )
}

export const ROLE_META: Record<Role, { chip: string; bar: string; dot: string; privilege: string; icon: typeof Lock }> = {
  Admin: { chip: 'bg-saffron-500/12 text-saffron-700 ring-saffron-600/30', bar: 'bg-saffron-500', dot: 'bg-saffron-500', privilege: 'Full visibility', icon: LockOpen },
  Support: { chip: 'bg-navy-900/[0.06] text-navy-800 ring-navy-900/20', bar: 'bg-navy-700', dot: 'bg-navy-700', privilege: 'Partial masking', icon: ShieldHalf },
  Analyst: { chip: 'bg-slate-100 text-slate-700 ring-slate-400/40', bar: 'bg-slate-400', dot: 'bg-slate-400', privilege: 'Aggregated / hashed', icon: Lock },
}
export function RoleBadge({ role, className = '', onDark = false }: { role: Role | string; className?: string; onDark?: boolean }) {
  const m = ROLE_META[role as Role]
  const chip = onDark ? 'bg-white/[0.07] text-slate-100 ring-white/15' : m?.chip ?? 'bg-slate-100 text-slate-600 ring-slate-300'
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-sm px-1.5 py-0.5 text-[11px] font-semibold ring-1 ring-inset ${chip} ${className}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${onDark ? (role === 'Admin' ? 'bg-saffron-500' : 'bg-slate-300') : m?.dot ?? 'bg-slate-400'}`} />
      {role}
    </span>
  )
}

export function Spinner({ className = 'h-4 w-4' }: { className?: string }) {
  return <span role="status" aria-label="Loading" className={`inline-block animate-spin rounded-full border-2 border-current border-t-transparent ${className}`} />
}

export function Card({ title, subtitle, right, children, className = '', bodyClass = '' }: {
  title?: ReactNode; subtitle?: ReactNode; right?: ReactNode; children: ReactNode; className?: string; bodyClass?: string
}) {
  return (
    <section className={`card ${className}`}>
      {(title || right) && (
        <header className="flex min-h-[40px] flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-slate-200 px-3.5 py-2">
          <div className="min-w-0">
            <h3 className="text-[12.5px] font-semibold text-slate-900">{title}</h3>
            {subtitle && <p className="mt-px text-[11.5px] text-slate-500">{subtitle}</p>}
          </div>
          {right}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  )
}

export function ErrorPanel({ children, title = 'Request failed' }: { children: ReactNode; title?: string }) {
  return (
    <div role="alert" className="rounded border border-red-200 border-l-[3px] border-l-red-600 bg-red-50/60 px-3 py-2.5 text-[12.5px] text-red-900">
      <div className="font-semibold">{title}</div>
      <div className="mt-0.5 break-words font-mono text-[12px] text-red-800">{children}</div>
    </div>
  )
}

export function EmptyState({ icon, title, children }: { icon: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex items-start gap-3 rounded border border-dashed border-slate-300 bg-white/60 px-4 py-5">
      <span className="mt-0.5 text-slate-400">{icon}</span>
      <div>
        <div className="text-[12.5px] font-semibold text-slate-700">{title}</div>
        {children && <div className="mt-0.5 text-[12px] text-slate-500">{children}</div>}
      </div>
    </div>
  )
}
