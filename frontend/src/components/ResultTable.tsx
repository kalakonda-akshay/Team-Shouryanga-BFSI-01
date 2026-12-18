import { classify, splitScrub, summarize, type CellKind } from '../lib/mask'
import type { Cell, QueryResponse } from '../lib/types'

export const KIND_LABEL: Record<CellKind, string> = {
  null: 'null', raw: 'visible', masked: 'partial mask', hash: 'HMAC hash', redacted: 'redacted', band: 'banded', scrubbed: 'scrubbed text',
}

export const KIND_STYLE: Record<CellKind, string> = {
  null: 'text-slate-300',
  raw: 'text-slate-800',
  masked: 'bg-amber-50 text-amber-900 ring-1 ring-inset ring-amber-300/70',
  hash: 'bg-navy-900/[0.06] text-navy-800 ring-1 ring-inset ring-navy-900/15',
  redacted: 'bg-red-50 text-red-700 ring-1 ring-inset ring-red-300/70',
  band: 'bg-slate-100 text-slate-700 ring-1 ring-inset ring-slate-300',
  scrubbed: 'text-slate-800',
}

/** Solid swatch colours for bars and legends. */
export const KIND_SOLID: Record<CellKind, string> = {
  null: 'bg-slate-200', raw: 'bg-emerald-500', masked: 'bg-amber-400', hash: 'bg-navy-700', redacted: 'bg-red-500', band: 'bg-slate-400', scrubbed: 'bg-red-300',
}

export function CellView({ v }: { v: Cell }) {
  const kind = classify(v)
  if (kind === 'null') return <span className="text-slate-300">NULL</span>
  const s = String(v)
  if (kind === 'scrubbed') {
    return (
      <span className="whitespace-pre-wrap break-words">
        {splitScrub(s).map((p, i) =>
          p.hit ? <mark key={i} className="rounded-sm bg-red-100 px-0.5 text-red-700">{p.text}</mark> : <span key={i}>{p.text}</span>,
        )}
      </span>
    )
  }
  if (kind === 'raw') return <span className="break-words">{s}</span>
  return <span className={`rounded-sm px-1 py-px ${KIND_STYLE[kind]}`}>{s}</span>
}

export function Legend() {
  const items: CellKind[] = ['raw', 'masked', 'hash', 'band', 'redacted', 'scrubbed']
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-slate-500">
      {items.map((k) => (
        <span key={k} className="inline-flex items-center gap-1.5">
          <span className={`inline-block h-2 w-2 rounded-[1px] ${KIND_SOLID[k]}`} />
          {KIND_LABEL[k]}
        </span>
      ))}
    </div>
  )
}

/** Stacked proportion bar: how much of a result the gateway left visible vs transformed. */
export function MaskBar({ res, className = '' }: { res: QueryResponse; className?: string }) {
  const s = summarize(res)
  const kinds: CellKind[] = ['raw', 'masked', 'hash', 'band', 'scrubbed', 'redacted']
  const total = kinds.reduce((a, k) => a + s[k], 0)
  if (!total) return <div className={`h-1.5 rounded-full bg-slate-100 ${className}`} />
  return (
    <div className={`flex h-1.5 overflow-hidden rounded-full bg-slate-100 ${className}`} role="img"
      aria-label={kinds.filter((k) => s[k]).map((k) => `${s[k]} ${KIND_LABEL[k]}`).join(', ')}>
      {kinds.map((k) => s[k] > 0 && <span key={k} className={KIND_SOLID[k]} style={{ width: `${(s[k] / total) * 100}%` }} title={`${s[k]} ${KIND_LABEL[k]}`} />)}
    </div>
  )
}

export function CellStats({ res }: { res: QueryResponse }) {
  const s = summarize(res)
  const parts: [string, number, string][] = [
    ['visible', s.raw, 'text-emerald-700'], ['masked', s.masked, 'text-amber-700'], ['hashed', s.hash, 'text-navy-800'],
    ['banded', s.band, 'text-slate-600'], ['scrubbed', s.scrubbed, 'text-red-600'], ['redacted', s.redacted, 'text-red-700'],
  ]
  return (
    <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] tnum">
      {parts.map(([label, n, cls]) => (
        <span key={label} className={n ? cls : 'text-slate-300'}><b className="font-semibold">{n}</b> {label}</span>
      ))}
    </div>
  )
}

export function ResultTable({ res, maxHeight = 420 }: { res: QueryResponse; maxHeight?: number }) {
  if (!res.columns.length) return <div className="p-4 text-[12.5px] text-slate-500">No columns returned.</div>
  const numeric = res.columns.map((_, ci) => res.rows.length > 0 && res.rows.every((r) => r[ci] === null || typeof r[ci] === 'number'))
  return (
    <div className="overflow-auto" style={{ maxHeight }}>
      <table className="w-full border-separate border-spacing-0 text-left font-mono text-[11.5px] tnum">
        <thead>
          <tr>
            <th className="sticky top-0 z-10 w-9 border-b border-slate-200 bg-slate-50 px-2 py-1.5 text-right text-[10px] font-medium text-slate-400">#</th>
            {res.columns.map((c, i) => (
              <th key={i} className={`sticky top-0 z-10 whitespace-nowrap border-b border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[10.5px] font-semibold text-slate-600 ${numeric[i] ? 'text-right' : ''}`}>{c}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {res.rows.map((r, ri) => (
            <tr key={ri} className="group">
              <td className="border-b border-slate-100 px-2 py-1 text-right text-[10px] text-slate-300 group-hover:bg-slate-50">{ri + 1}</td>
              {r.map((c, ci) => (
                <td key={ci} className={`max-w-[320px] border-b border-slate-100 px-2.5 py-1 align-top group-hover:bg-slate-50 ${numeric[ci] ? 'text-right' : ''}`}><CellView v={c} /></td>
              ))}
            </tr>
          ))}
          {!res.rows.length && (
            <tr><td colSpan={res.columns.length + 1} className="px-3 py-6 text-center font-sans text-[12.5px] text-slate-400">0 rows returned</td></tr>
          )}
        </tbody>
      </table>
    </div>
  )
}
