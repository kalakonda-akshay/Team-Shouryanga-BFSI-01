import { useState } from 'react'
import { ChevronDown, Code2 } from 'lucide-react'
import { formatSql } from '../lib/mask'
import { tokenizeSql } from '../lib/sqlHighlight'

export interface SqlItem { label: string; sql: string; tables: string[] }

export function SqlDrawer({ items }: { items: SqlItem[] }) {
  const [open, setOpen] = useState(false)
  const [idx, setIdx] = useState(0)
  if (!items.length) return null
  const cur = items[Math.min(idx, items.length - 1)]
  const text = formatSql(cur.sql)
  return (
    <div className="card overflow-hidden">
      <button onClick={() => setOpen(!open)} aria-expanded={open} className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors hover:bg-slate-50">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px] font-semibold text-slate-900">
          <Code2 className="h-4 w-4 text-saffron-600" /> Rewritten SQL
          <span className="text-[11.5px] font-normal text-slate-500">base tables are wrapped in masking subqueries before WHERE / JOIN / LIMIT</span>
        </span>
        <ChevronDown className={`h-4 w-4 shrink-0 text-slate-400 transition-transform duration-150 ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && (
        <div className="border-t border-slate-200">
          <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-50 px-3.5 py-1.5">
            <div className="flex gap-1" role="tablist">
              {items.map((it, i) => (
                <button key={it.label} role="tab" aria-selected={i === idx} onClick={() => setIdx(i)}
                  className={`rounded-sm px-2 py-0.5 text-[11.5px] font-medium transition-colors ${i === idx ? 'bg-navy-900 text-white' : 'text-slate-600 hover:bg-slate-200'}`}>
                  {it.label}
                </button>
              ))}
            </div>
            <div className="text-[11px] text-slate-500">
              Tables wrapped: <span className="font-mono text-slate-700">{cur.tables.join(', ') || '—'}</span>
            </div>
          </div>
          <pre className="max-h-[360px] overflow-auto whitespace-pre-wrap break-words bg-navy-950 px-4 py-3 font-mono text-[12px] leading-[20px] text-slate-200">
            {tokenizeSql(text).map((t, i) => <span key={i} className={t.kind === 'ws' ? undefined : `sql-${t.kind}`}>{t.text}</span>)}
          </pre>
        </div>
      )}
    </div>
  )
}
