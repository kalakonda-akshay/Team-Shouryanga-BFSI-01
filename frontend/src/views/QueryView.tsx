import { useState } from 'react'
import { ChevronLeft, ChevronRight, Columns3, Database, Download, FileText, Fingerprint, Landmark, LifeBuoy, Play, Table2, Terminal, type LucideIcon } from 'lucide-react'
import { useSession } from '../context/Session'
import { BANKING_PRESETS } from '../lib/presets'
import { ROLES, ROLE_USERS } from '../lib/config'
import { summarize } from '../lib/mask'
import type { Outcome, QueryResponse, Role } from '../lib/types'
import { Card, EmptyState, ErrorPanel, ROLE_META, RoleBadge, Spinner } from '../components/ui'
import { CellStats, CellView, Legend, MaskBar, ResultTable } from '../components/ResultTable'
import { SqlDrawer, type SqlItem } from '../components/SqlDrawer'
import { SqlEditor } from '../components/SqlEditor'
import { useToast } from '../components/Toast'

/** Presentation metadata only — the SQL itself still comes from lib/presets. */
const PRESET_UI: Record<string, { icon: LucideIcon; blurb: string; chips: string[] }> = {
  c360: { icon: Landmark, blurb: 'Joins customers, accounts and cards to show contact, balance and card data together.', chips: ['3 tables', 'PII · financial'] },
  kyc: { icon: Fingerprint, blurb: 'Government identifiers and a JSON KYC payload — the highest-sensitivity columns.', chips: ['PAN', 'Aadhaar', 'JSON'] },
  tickets: { icon: LifeBuoy, blurb: 'Free-text agent notes where customers paste identifiers; scrubbed inside the query.', chips: ['Free text', 'Scrubbing'] },
  loans: { icon: FileText, blurb: 'A column with an opaque header that actually holds PANs. Detected by content, not name.', chips: ['col_7', 'Content scan'] },
}

type View = 'panels' | 'inspect'
interface Single { role: Role | string; out: Outcome<QueryResponse> }

const VISIBILITY: Record<Role, string> = {
  Admin: 'Sees stored values. Every query is written to the audit chain.',
  Support: 'Sees enough to verify a customer; identifiers are partially masked or hashed.',
  Analyst: 'Sees aggregate-safe data; identifiers hashed or redacted, balances banded.',
}

function explain(role: Role, res: QueryResponse): string {
  const s = summarize(res)
  const t = s.masked + s.hash + s.redacted + s.band + s.scrubbed
  if (role === 'Admin' && t === 0) return 'No transformations applied — values are returned as stored.'
  if (t === 0) return 'No sensitive columns in this result, so nothing needed masking.'
  const bits = [
    s.masked && `${s.masked} partially masked`, s.hash && `${s.hash} hashed`, s.band && `${s.band} banded`,
    s.scrubbed && `${s.scrubbed} scrubbed`, s.redacted && `${s.redacted} redacted`,
  ].filter(Boolean)
  return `${bits.join(', ')} — transformed inside the database query before leaving the gateway.`
}

export function QueryView() {
  const s = useSession()
  const toast = useToast()
  const [sql, setSql] = useState(BANKING_PRESETS[0].sql)
  const [presetId, setPresetId] = useState(BANKING_PRESETS[0].id)
  const [single, setSingle] = useState<Single | null>(null)
  const [compare, setCompare] = useState<Record<Role, Outcome<QueryResponse>> | null>(null)
  const [busy, setBusy] = useState<'run' | 'compare' | null>(null)
  const [view, setView] = useState<View>('panels')
  const [rowIdx, setRowIdx] = useState(0)
  const [showSchema, setShowSchema] = useState(false)
  const [history, setHistory] = useState<string[]>([])

  function recordHistory(q: string) {
    const trimmed = q.trim()
    if (!trimmed) return
    setHistory((prev) => [trimmed, ...prev.filter((x) => x !== trimmed)].slice(0, 5))
  }

  function exportCsv(res: QueryResponse, roleLabel: string) {
    const esc = (v: unknown) => {
      const s = v === null || v === undefined ? '' : String(v)
      return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
    }
    const lines = [res.columns.map(esc).join(','), ...res.rows.map((r) => r.map(esc).join(','))]
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `saffron_${roleLabel.toLowerCase()}_masked.csv`
    a.click()
    URL.revokeObjectURL(url)
  }

  async function run() {
    if (busy || !sql.trim()) return
    setBusy('run')
    setCompare(null)
    recordHistory(sql)
    const out = await s.runQuery(sql)
    setSingle({ role: s.effectiveRole ?? s.role ?? '—', out })
    setBusy(null)
    if (out.ok) toast('success', 'Query executed', `${out.data.row_count} rows · ${out.data.latency_ms.toFixed(2)} ms`)
    else toast('error', 'Gateway rejected the query', out.error)
  }

  async function runCompare() {
    if (busy || !sql.trim()) return
    setBusy('compare')
    setSingle(null)
    setRowIdx(0)
    recordHistory(sql)
    const results = await Promise.all(ROLES.map((r) => s.queryAs(ROLE_USERS[r], sql)))
    setCompare({ Admin: results[0], Support: results[1], Analyst: results[2] })
    setBusy(null)
    const failed = results.filter((r) => !r.ok).length
    if (failed === 0) toast('success', 'Comparison complete', 'Same statement executed as Admin, Support and Analyst')
    else toast('error', `${failed} of 3 roles returned an error`, 'See the affected role panel for the gateway message')
  }

  const drawerItems: SqlItem[] = []
  if (single?.out.ok) drawerItems.push({ label: String(single.role), sql: single.out.data.rewritten_sql, tables: single.out.data.tables })
  if (compare) for (const r of ROLES) { const o = compare[r]; if (o.ok) drawerItems.push({ label: r, sql: o.data.rewritten_sql, tables: o.data.tables }) }

  const loginOk = s.loginState === 'ok'
  const activePreset = BANKING_PRESETS.find((p) => p.id === presetId)

  return (
    <div className="space-y-4">
      {/* Scenario selector — one segmented control, not four floating cards */}
      <section aria-label="Banking scenario presets">
        <div className="mb-1.5 flex items-baseline justify-between">
          <h2 className="label">Scenario</h2>
          <span className="text-[11px] text-slate-400">Loads a ready-made statement into the editor</span>
        </div>
        <div role="radiogroup" className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-slate-200 bg-slate-200 sm:grid-cols-2 xl:grid-cols-4">
          {BANKING_PRESETS.map((p) => {
            const ui = PRESET_UI[p.id] ?? { icon: Terminal, blurb: p.subtitle, chips: [] }
            const Icon = ui.icon
            const active = presetId === p.id
            return (
              <button key={p.id} role="radio" aria-checked={active} onClick={() => { setPresetId(p.id); setSql(p.sql) }}
                className={`group relative flex flex-col gap-1.5 px-3.5 py-3 text-left transition-colors duration-150 focus:outline-none focus-visible:z-10 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-saffron-500/50
                  ${active ? 'bg-white' : 'bg-slate-50/70 hover:bg-white'}`}>
                <span className={`absolute inset-x-0 top-0 h-[2px] transition-colors ${active ? 'bg-saffron-500' : 'bg-transparent group-hover:bg-slate-300'}`} />
                <span className="flex items-center gap-2">
                  <Icon className={`h-[15px] w-[15px] ${active ? 'text-saffron-600' : 'text-slate-400 group-hover:text-slate-600'}`} strokeWidth={1.75} />
                  <span className={`text-[12.5px] font-semibold ${active ? 'text-slate-900' : 'text-slate-700'}`}>{p.title}</span>
                  <span className={`ml-auto h-3.5 w-3.5 rounded-full border transition-colors ${active ? 'border-saffron-500 bg-saffron-500 shadow-[inset_0_0_0_3px_#fff]' : 'border-slate-300'}`} />
                </span>
                <span className="text-[11.5px] leading-snug text-slate-500">{ui.blurb}</span>
                <span className="mt-0.5 flex flex-wrap gap-1">
                  {ui.chips.map((c) => <span key={c} className="rounded-sm border border-slate-200 bg-white px-1.5 py-px font-mono text-[10px] text-slate-500">{c}</span>)}
                </span>
              </button>
            )
          })}
        </div>
      </section>

      {/* Editor */}
      <section aria-label="SQL editor" className="card overflow-hidden">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-slate-200 bg-slate-50 px-3 py-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-3.5 w-3.5 text-slate-400" />
            <span className="font-mono text-[12px] font-medium text-slate-800">{activePreset ? `${activePreset.id}.sql` : 'untitled.sql'}</span>
            {!activePreset && <span className="rounded-sm bg-saffron-500/15 px-1.5 text-[10px] font-semibold text-saffron-700">EDITED</span>}
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-sm border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-600">
            <Database className="h-3 w-3 text-slate-400" />{s.backend}{s.branch ? ` · ${s.branch}` : ''}
          </span>
          <span className="hidden text-[11px] text-slate-500 md:inline">Single SELECT · masking is applied inside the rewritten query</span>

          <div className="ml-auto flex items-center gap-2">
            <button className="btn-ghost" onClick={() => setShowSchema((v) => !v)} title="Browse tables & columns">
              <Table2 className="h-3.5 w-3.5" /> Schema
            </button>
            <button className="btn-ghost" disabled={!!busy || !sql.trim()} onClick={runCompare}>
              {busy === 'compare' ? <Spinner className="h-3.5 w-3.5" /> : <Columns3 className="h-3.5 w-3.5" />}
              Compare 3 roles
            </button>
            <button className="btn-primary" disabled={!!busy || !loginOk || !sql.trim()} onClick={run} title="Run as the signed-in user (Ctrl/⌘ + Enter)">
              {busy === 'run' ? <Spinner className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5 fill-current" />}
              Run{s.effectiveRole ? <> as {s.effectiveRole}</> : null}
              <span className="ml-1 hidden items-center gap-0.5 sm:inline-flex"><kbd className="kbd !border-navy-950/20 !bg-navy-950/10 !text-navy-950/70">⌘</kbd><kbd className="kbd !border-navy-950/20 !bg-navy-950/10 !text-navy-950/70">↵</kbd></span>
            </button>
          </div>
        </div>
        {showSchema && s.catalog?.catalog.tables && (
          <div className="max-h-[200px] overflow-y-auto border-b border-slate-200 bg-slate-50/90 px-3 py-2.5 text-[11.5px]">
            <div className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-slate-500">
              Schema Explorer (click a column to insert into SQL)
            </div>
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-3">
              {Object.entries(s.catalog.catalog.tables).map(([tname, tdef]) => (
                <div key={tname} className="rounded border border-slate-200 bg-white p-2">
                  <div className="mb-1 font-mono text-[11px] font-semibold text-navy-900">{tname}</div>
                  <div className="flex flex-wrap gap-1">
                    {Object.entries(tdef.columns).map(([cname, cmeta]) => {
                      const ident = /[A-Z]/.test(cname) ? `"${cname}"` : cname
                      return (
                        <button
                          key={cname}
                          type="button"
                          onClick={() => { setSql((prev) => `${prev}${prev.endsWith(' ') || prev.endsWith('\n') ? '' : ' '}${ident}`); setPresetId('') }}
                          title={`${cmeta.tag} (${cmeta.sub_type})`}
                          className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-700 hover:border-saffron-500 hover:bg-saffron-50"
                        >
                          {cname}
                        </button>
                      )
                    })}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
        <div className="p-3">
          <SqlEditor value={sql} onChange={(v) => { setSql(v); setPresetId('') }} onRun={run} />
          {history.length > 0 && (
            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="font-semibold uppercase tracking-wider text-slate-400">Recent:</span>
              {history.map((h, i) => (
                <button
                  key={i}
                  type="button"
                  onClick={() => { setSql(h); setPresetId('') }}
                  title={h}
                  className="max-w-[240px] truncate rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10.5px] text-slate-600 hover:border-saffron-500 hover:text-slate-900"
                >
                  {h.replace(/\s+/g, ' ')}
                </button>
              ))}
            </div>
          )}
        </div>
      </section>

      {!single && !compare && !busy && (
        <EmptyState
          icon={<Columns3 className="h-6 w-6" />}
          title="Ready to inspect role-based masking"
        >
          Click <b>Compare 3 roles</b> to run the same SQL as Admin, Support and Analyst side-by-side, or click <b>Run</b> to execute as your active role.
        </EmptyState>
      )}

      {busy === 'compare' && (
        <div className="grid grid-cols-1 gap-3 2xl:grid-cols-3" aria-busy>
          {ROLES.map((r) => (
            <div key={r} className="card overflow-hidden">
              <div className={`h-[3px] ${ROLE_META[r].bar}`} />
              <div className="flex items-center gap-2 border-b border-slate-200 px-3.5 py-2.5"><RoleBadge role={r} /><Spinner className="ml-auto h-3.5 w-3.5 text-slate-400" /></div>
              <div className="space-y-2 p-3.5">{[70, 90, 55, 80].map((w, i) => <div key={i} className="h-3 animate-pulse rounded-sm bg-slate-100" style={{ width: `${w}%` }} />)}</div>
            </div>
          ))}
        </div>
      )}

      {/* Single result */}
      {single && (
        <Card
          title={
            <span className="flex items-center gap-2">
              Result <RoleBadge role={single.role} />
              {s.branch && (
                <span className="rounded border border-saffron-400/50 bg-saffron-50 px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-saffron-800">
                  Branch: {s.branch}
                </span>
              )}
            </span>
          }
          right={single.out.ok ? (
            <div className="flex items-center gap-4 text-[12px] tnum">
              <CellStats res={single.out.data} />
              <span className="text-slate-500"><b className="text-slate-900">{single.out.data.row_count}</b> rows</span>
              <span className="text-slate-500"><b className="text-slate-900">{single.out.data.latency_ms.toFixed(2)}</b> ms</span>
              <button className="btn-ghost !py-1 !text-[11px]" onClick={() => single.out.ok && exportCsv(single.out.data, String(single.role))}>
                <Download className="h-3.5 w-3.5" /> Export CSV
              </button>
            </div>
          ) : undefined}
          className="animate-fade-up"
        >
          {single.out.ok ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 px-3.5 py-2"><Legend /><MaskBar res={single.out.data} className="w-40" /></div>
              <ResultTable res={single.out.data} maxHeight={460} />
            </>
          ) : (
            <div className="p-3.5"><ErrorPanel title={`Rejected (HTTP ${single.out.status || 'network'})`}>{single.out.error}</ErrorPanel></div>
          )}
        </Card>
      )}

      {/* Comparison */}
      {compare && busy !== 'compare' && (
        <section aria-label="Role comparison" className="animate-fade-up space-y-3">
          <div className="flex flex-wrap items-end justify-between gap-2">
            <div>
              <h2 className="text-[14px] font-semibold text-slate-900">Same statement, three clearances</h2>
              <p className="text-[12px] text-slate-500">Identical SQL, executed once per role. The differences below are the masking policy at work.</p>
            </div>
            <div role="tablist" aria-label="Comparison layout" className="flex rounded border border-slate-200 bg-white p-px">
              {([['panels', 'Result panels'], ['inspect', 'Row inspector']] as [View, string][]).map(([id, label]) => (
                <button key={id} role="tab" aria-selected={view === id} onClick={() => setView(id)}
                  className={`rounded-[2px] px-3 py-1 text-[12px] font-medium transition-colors ${view === id ? 'bg-navy-900 text-white' : 'text-slate-600 hover:bg-slate-50'}`}>{label}</button>
              ))}
            </div>
          </div>

          {/* Summary matrix */}
          <div className="card overflow-hidden">
            <div className="grid grid-cols-1 divide-y divide-slate-200 lg:grid-cols-3 lg:divide-x lg:divide-y-0">
              {ROLES.map((r) => {
                const o = compare[r]
                const m = ROLE_META[r]
                const Icon = m.icon
                return (
                  <div key={r} className="relative px-3.5 py-3">
                    <span className={`absolute inset-x-0 top-0 h-[3px] ${m.bar}`} />
                    <div className="flex items-center gap-2">
                      <RoleBadge role={r} />
                      <span className="flex items-center gap-1 text-[11px] font-medium text-slate-500"><Icon className="h-3 w-3" />{m.privilege}</span>
                      <span className="ml-auto font-mono text-[10.5px] text-slate-400">{ROLE_USERS[r]}</span>
                    </div>
                    {o.ok ? (
                      <>
                        <MaskBar res={o.data} className="mt-2.5" />
                        <div className="mt-1.5 flex items-center justify-between gap-2"><CellStats res={o.data} /></div>
                        <p className="mt-2 text-[11.5px] leading-snug text-slate-600">{explain(r, o.data)}</p>
                      </>
                    ) : (
                      <p className="mt-2.5 text-[11.5px] font-medium text-red-700">Rejected — {o.status ? `HTTP ${o.status}` : 'network error'}</p>
                    )}
                    <p className="mt-1 text-[10.5px] leading-snug text-slate-400">{VISIBILITY[r]}</p>
                  </div>
                )
              })}
            </div>
            <div className="border-t border-slate-100 bg-slate-50 px-3.5 py-1.5"><Legend /></div>
          </div>

          {view === 'panels' ? (
            <div className="grid grid-cols-1 gap-3 2xl:grid-cols-3">
              {ROLES.map((r) => {
                const o = compare[r]
                return (
                  <section key={r} className="card overflow-hidden">
                    <div className={`h-[3px] ${ROLE_META[r].bar}`} />
                    <header className="flex items-center justify-between gap-3 border-b border-slate-200 px-3.5 py-2">
                      <span className="flex items-center gap-2"><RoleBadge role={r} /><span className="font-mono text-[11px] text-slate-400">{ROLE_USERS[r]}</span></span>
                      {o.ok && (
                        <span className="flex items-center gap-3 text-[11.5px] tnum text-slate-500">
                          <span><b className="text-slate-900">{o.data.row_count}</b> rows</span>
                          <span><b className="text-slate-900">{o.data.latency_ms.toFixed(2)}</b> ms</span>
                        </span>
                      )}
                    </header>
                    {o.ok ? <ResultTable res={o.data} maxHeight={420} /> : (
                      <div className="p-3.5"><ErrorPanel title={`Rejected (HTTP ${o.status || 'network'})`}>{o.error}</ErrorPanel></div>
                    )}
                  </section>
                )
              })}
            </div>
          ) : (
            <RowInspector compare={compare} rowIdx={rowIdx} setRowIdx={setRowIdx} />
          )}
        </section>
      )}

      {!single && !compare && !busy && (
        <EmptyState icon={<Columns3 className="h-4 w-4" />} title="No results yet">
          Choose a scenario, then <b>Run</b> as the signed-in user, or <b>Compare 3 roles</b> to execute the same statement as Admin, Support and Analyst side by side.
        </EmptyState>
      )}

      {drawerItems.length > 0 && <SqlDrawer items={drawerItems} />}
    </div>
  )
}

/** One result row, one column per line, three roles across: shows exactly what each role's policy did to each field. */
function RowInspector({ compare, rowIdx, setRowIdx }: { compare: Record<Role, Outcome<QueryResponse>>; rowIdx: number; setRowIdx: (n: number) => void }) {
  const ok = ROLES.map((r) => compare[r]).filter((o): o is { ok: true; data: QueryResponse } => o.ok)
  const base = compare.Admin.ok ? compare.Admin.data : ok[0]?.data
  if (!base) return <ErrorPanel title="Nothing to inspect">Every role was rejected, so there are no rows to compare.</ErrorPanel>
  const maxRows = Math.max(...ok.map((o) => o.data.rows.length))
  const idx = Math.min(rowIdx, Math.max(0, maxRows - 1))
  if (maxRows === 0) return <EmptyState icon={<Columns3 className="h-4 w-4" />} title="0 rows returned">The statement matched no rows for any role.</EmptyState>

  return (
    <Card
      title="Row inspector"
      subtitle="Field-by-field view of one row across roles"
      right={
        <div className="flex items-center gap-1.5 text-[12px] tnum text-slate-500">
          <button className="btn-ghost !px-1.5 !py-1" disabled={idx === 0} onClick={() => setRowIdx(idx - 1)} aria-label="Previous row"><ChevronLeft className="h-3.5 w-3.5" /></button>
          <span>Row <b className="text-slate-900">{idx + 1}</b> of {maxRows}</span>
          <button className="btn-ghost !px-1.5 !py-1" disabled={idx >= maxRows - 1} onClick={() => setRowIdx(idx + 1)} aria-label="Next row"><ChevronRight className="h-3.5 w-3.5" /></button>
        </div>
      }
    >
      <div className="overflow-x-auto">
        <table className="w-full border-separate border-spacing-0 text-left text-[12px]">
          <thead>
            <tr>
              <th className="sticky left-0 border-b border-slate-200 bg-slate-50 px-3.5 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-slate-500">Column</th>
              {ROLES.map((r) => (
                <th key={r} className="border-b border-slate-200 bg-slate-50 px-3 py-2 text-left"><RoleBadge role={r} /></th>
              ))}
            </tr>
          </thead>
          <tbody>
            {base.columns.map((c, ci) => {
              const cells = ROLES.map((r) => {
                const o = compare[r]
                if (!o.ok) return { r, v: undefined as undefined, failed: true }
                const ri = o.data.columns.indexOf(c)
                const v = ri >= 0 ? o.data.rows[idx]?.[ri] : undefined
                return { r, v, failed: false }
              })
              const differs = new Set(cells.map((x) => String(x.v))).size > 1
              return (
                <tr key={ci} className="group">
                  <td className="sticky left-0 border-b border-slate-100 bg-white px-3.5 py-2 font-mono text-[11.5px] font-medium text-slate-800 group-hover:bg-slate-50">
                    <span className="flex items-center gap-2">
                      <span className={`h-1.5 w-1.5 rounded-full ${differs ? 'bg-saffron-500' : 'bg-slate-200'}`} title={differs ? 'Value differs by role' : 'Identical for all roles'} />
                      {c}
                    </span>
                  </td>
                  {cells.map(({ r, v, failed }) => (
                    <td key={r} className="max-w-[320px] border-b border-slate-100 px-3 py-2 align-top font-mono text-[11.5px] group-hover:bg-slate-50">
                      {failed ? <span className="font-sans text-red-600">rejected</span> : v === undefined ? <span className="text-slate-300">—</span> : <CellView v={v} />}
                    </td>
                  ))}
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      <div className="flex items-center gap-2 border-t border-slate-100 bg-slate-50 px-3.5 py-1.5 text-[11px] text-slate-500">
        <span className="h-1.5 w-1.5 rounded-full bg-saffron-500" /> marks a column whose value changes depending on role
      </div>
    </Card>
  )
}
