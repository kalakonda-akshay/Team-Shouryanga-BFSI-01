import { useCallback, useEffect, useState } from 'react'
import { BadgeCheck, Download, Link2, RefreshCw, ShieldCheck, ShieldX } from 'lucide-react'
import { useSession } from '../context/Session'
import { api } from '../lib/api'
import type { AuditLogEntry, AuditVerify, LeakReport } from '../lib/types'
import { Card, ErrorPanel, Spinner } from '../components/ui'

export function ComplianceView() {
  const s = useSession()
  const [limit, setLimit] = useState(20)
  const [leak, setLeak] = useState<LeakReport | null>(null)
  const [leakErr, setLeakErr] = useState<string | null>(null)
  const [leakBusy, setLeakBusy] = useState(false)
  const [audit, setAudit] = useState<AuditVerify | null>(null)
  const [auditErr, setAuditErr] = useState<string | null>(null)
  const [auditBusy, setAuditBusy] = useState(false)
  const [logs, setLogs] = useState<AuditLogEntry[]>([])
  const [logsBusy, setLogsBusy] = useState(false)

  const runLeak = useCallback(async () => {
    if (!s.token) return
    setLeakBusy(true)
    setLeakErr(null)
    const r = await api.leakScore(s.backend, limit, s.token)
    if (r.ok) setLeak(r.data); else { setLeak(null); setLeakErr(r.error) }
    setLeakBusy(false)
  }, [s.backend, limit, s.token])

  const runAudit = useCallback(async () => {
    if (!s.token) return
    setAuditBusy(true)
    setAuditErr(null)
    const r = await api.auditVerify(s.token)
    if (r.ok) setAudit(r.data); else { setAudit(null); setAuditErr(r.error) }
    setAuditBusy(false)
  }, [s.token])

  const loadLogs = useCallback(async () => {
    if (!s.token) return
    setLogsBusy(true)
    const r = await api.auditLogs(25, s.token)
    if (r.ok) setLogs(r.data.entries)
    setLogsBusy(false)
  }, [s.token])

  useEffect(() => { if (s.token) { runAudit(); loadLogs() } }, [s.token, runAudit, loadLogs])
  useEffect(() => { if (s.token) runLeak() }, [s.backend, s.token]) // eslint-disable-line react-hooks/exhaustive-deps

  const clean = leak && leak.leaked_cells === 0

  return (
    <div className="space-y-4">
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
      <Card
        title="Automated Leak Score"
        subtitle={<>Runs <span className="font-mono">SELECT *</span> on every table as Support &amp; Analyst and compares against Admin</>}
        right={
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="leak-limit" className="label">Rows / table</label>
            <input id="leak-limit" aria-label="Rows per table" type="number" min={1} max={100} className="input !w-16 tnum" value={limit} onChange={(e) => setLimit(Math.max(1, Math.min(100, Number(e.target.value) || 1)))} />
            <button className="btn-dark" onClick={runLeak} disabled={leakBusy}>{leakBusy ? <Spinner className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />} Run</button>
            {leak && (
              <button
                className="btn-ghost"
                onClick={() => {
                  const cert = {
                    generated_at: new Date().toISOString(),
                    project: 'Saffron Bank SQL Masking Gateway (ZENITH 2K26 BFSI-01)',
                    backend: s.backend,
                    leak_score: leak,
                    audit_chain: audit,
                  }
                  const blob = new Blob([JSON.stringify(cert, null, 2)], { type: 'application/json' })
                  const url = URL.createObjectURL(blob)
                  const a = document.createElement('a')
                  a.href = url
                  a.download = `saffron_compliance_certificate_${s.backend}.json`
                  a.click()
                  URL.revokeObjectURL(url)
                }}
              >
                <Download className="h-3.5 w-3.5" /> Certificate
              </button>
            )}
          </div>
        }
      >
        {leakBusy && !leak && (
          <div className="flex items-center gap-2 p-6 text-[13px] text-slate-500"><Spinner /> Querying every table as two roles — this can take a few seconds on joins…</div>
        )}
        {leakErr && <div className="p-4"><ErrorPanel title="Leak score failed">{leakErr}</ErrorPanel></div>}
        {leak && (
          <div className={leakBusy ? 'opacity-60 transition-opacity' : ''}>
            <div className={`flex flex-wrap items-center gap-5 px-5 py-5 ${clean ? 'bg-emerald-50' : 'bg-red-50'}`}>
              <span className={`flex h-14 w-14 items-center justify-center rounded text-white ${clean ? 'bg-emerald-600' : 'bg-red-600'}`}>
                {clean ? <ShieldCheck className="h-9 w-9" /> : <ShieldX className="h-9 w-9" />}
              </span>
              <div>
                <div className={`text-[34px] font-bold leading-none tracking-tight tnum ${clean ? 'text-emerald-700' : 'text-red-700'}`}>
                  {leak.leak_free_pct.toFixed(2)}% <span className="text-[22px] font-semibold">{clean ? 'Leak-Free' : 'Leak-Free — LEAKS FOUND'}</span>
                </div>
                <div className="mt-1.5 font-mono text-[13px] text-slate-700 tnum">
                  <b>{leak.leaked_cells.toLocaleString()}</b> leaks / <b>{leak.total_sensitive_cells.toLocaleString()}</b> sensitive cells · {leak.tables_checked} tables · limit {limit}
                </div>
              </div>
            </div>
            <div className="max-h-[440px] overflow-auto">
              <table className="w-full border-separate border-spacing-0 text-left text-[12px]">
                <thead>
                  <tr className="text-[10px] uppercase tracking-wider text-slate-500 sm:text-[10.5px]">
                    <th className="sticky top-0 border-b border-slate-200 bg-slate-50 px-2 py-2 font-semibold sm:px-3">Table</th>
                    <th className="sticky top-0 hidden border-b border-slate-200 bg-slate-50 px-3 py-2 text-right font-semibold sm:table-cell">Sensitive cols</th>
                    <th className="sticky top-0 border-b border-slate-200 bg-slate-50 px-2 py-2 text-right font-semibold sm:px-3">Cells</th>
                    <th className="sticky top-0 border-b border-slate-200 bg-slate-50 px-2 py-2 text-right font-semibold sm:px-3">Leaked</th>
                    <th className="sticky top-0 border-b border-slate-200 bg-slate-50 px-2 py-2 font-semibold sm:px-3">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {leak.tables.map((t) => (
                    <tr key={t.table} className="hover:bg-slate-50/70">
                      <td className="border-b border-slate-100 px-2 py-1.5 font-mono text-[11px] font-semibold text-slate-800 sm:px-3 sm:text-[11.5px]">{t.table}</td>
                      <td className="hidden border-b border-slate-100 px-3 py-1.5 text-right font-mono tnum sm:table-cell">{t.sensitive_cols}</td>
                      <td className="border-b border-slate-100 px-2 py-1.5 text-right font-mono tnum sm:px-3">{t.cells_checked.toLocaleString()}</td>
                      <td className={`border-b border-slate-100 px-2 py-1.5 text-right font-mono font-semibold tnum sm:px-3 ${t.leaked_cells ? 'text-red-600' : 'text-emerald-600'}`}>{t.leaked_cells}</td>
                      <td className="border-b border-slate-100 px-2 py-1.5 sm:px-3">
                        {t.cells_checked === 0
                          ? <span className="text-[11px] text-slate-400">no sensitive columns</span>
                          : t.leaked_cells === 0
                            ? <span className="inline-flex items-center gap-1 rounded bg-emerald-50 px-1.5 py-0.5 text-[10.5px] font-semibold text-emerald-700 ring-1 ring-inset ring-emerald-600/20">LEAK-FREE</span>
                            : <span className="inline-flex items-center gap-1 rounded bg-red-50 px-1.5 py-0.5 text-[10.5px] font-semibold text-red-700 ring-1 ring-inset ring-red-600/20">LEAK</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </Card>

      <Card
        title="Tamper-Proof Audit Chain"
        subtitle={<>Each JSONL entry stores <span className="font-mono">prev_hash → entry_hash</span> (SHA-256); literals are stripped from logged SQL</>}
        right={<button className="btn-dark" onClick={runAudit} disabled={auditBusy}>{auditBusy ? <Spinner className="h-3.5 w-3.5" /> : <BadgeCheck className="h-3.5 w-3.5" />} Verify chain</button>}
        className="self-start"
      >
        {auditErr && <div className="p-4"><ErrorPanel title="Audit verification failed">{auditErr}</ErrorPanel></div>}
        {!audit && !auditErr && <div className="flex items-center gap-2 p-6 text-[13px] text-slate-500"><Spinner /> Verifying…</div>}
        {audit && (
          <div className="space-y-4 p-5">
            {audit.valid ? (
              <div className="flex items-center gap-4 rounded-lg border border-emerald-300 border-l-[4px] border-l-emerald-600 bg-emerald-50 p-4">
                <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded bg-emerald-600 text-white"><ShieldCheck className="h-7 w-7" /></span>
                <div>
                  <div className="text-[17px] font-bold text-emerald-700 tnum">SHA-256 Chain Intact ({audit.total_entries.toLocaleString()} entries)</div>
                  <div className="mt-0.5 text-[12.5px] text-emerald-900/80">{audit.reason}</div>
                </div>
              </div>
            ) : (
              <div className="flex items-center gap-4 rounded-lg border border-red-400 border-l-[4px] border-l-red-600 bg-red-50 p-4">
                <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded bg-red-600 text-white"><ShieldX className="h-7 w-7" /></span>
                <div>
                  <div className="text-[17px] font-bold text-red-700 tnum">TAMPER DETECTED at Entry #{audit.broken_index}</div>
                  <div className="mt-0.5 font-mono text-[12.5px] text-red-900/80">{audit.reason}</div>
                  <div className="mt-0.5 text-[11.5px] text-red-800/70">{audit.total_entries.toLocaleString()} entries in log</div>
                </div>
              </div>
            )}

            {/* chain visual: derived from the live verification result only */}
            <ChainStrip audit={audit} />

            <ul className="space-y-1.5 text-[12px] text-slate-600">
              <li className="flex gap-2"><Link2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-saffron-600" /> Editing, deleting or re-ordering any entry breaks every hash after it and pinpoints the exact entry number.</li>
              <li className="flex gap-2"><Link2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-saffron-600" /> Returned row values and the masking salt are never logged — only role, tables, row count and latency.</li>
            </ul>
          </div>
        )}
      </Card>
    </div>

    <Card
      title="Recent Audit Log Entries"
      subtitle="Newest 25 sanitized events from audit_logs/audit.jsonl (literals stripped, zero raw PII)"
      right={
        <div className="flex items-center gap-2">
          {logs.length > 0 && (
            <button
              className="btn-ghost"
              onClick={() => {
                const blob = new Blob([logs.map((l) => JSON.stringify(l)).join('\n') + '\n'], { type: 'application/x-ndjson' })
                const url = URL.createObjectURL(blob)
                const a = document.createElement('a')
                a.href = url
                a.download = 'saffron_audit_logs.jsonl'
                a.click()
                URL.revokeObjectURL(url)
              }}
            >
              <Download className="h-3.5 w-3.5" /> Export JSONL
            </button>
          )}
          <button className="btn-ghost" onClick={loadLogs} disabled={logsBusy}>{logsBusy ? <Spinner className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />} Refresh</button>
        </div>
      }
    >
      <div className="max-h-[320px] overflow-auto">
        <table className="w-full border-separate border-spacing-0 text-left text-[12px]">
          <thead>
            <tr className="text-[10.5px] uppercase tracking-wider text-slate-500">
              {['User', 'Role', 'Status', 'Tables', 'Rows', 'Latency', 'Sanitized SQL'].map((h) => (
                <th key={h} className="sticky top-0 border-b border-slate-200 bg-slate-50 px-3 py-2 font-semibold">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {logs.map((e, idx) => (
              <tr key={e.entry_hash ?? idx} className="hover:bg-slate-50/70">
                <td className="border-b border-slate-100 px-3 py-1.5 font-mono text-[11.5px] font-semibold text-slate-800">{e.user}</td>
                <td className="border-b border-slate-100 px-3 py-1.5 font-mono text-[11px] text-slate-600">{e.role}</td>
                <td className="border-b border-slate-100 px-3 py-1.5">
                  <span className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] font-semibold ${e.status === 'allowed' ? 'bg-emerald-50 text-emerald-700' : 'bg-red-50 text-red-700'}`}>
                    {e.status}
                  </span>
                </td>
                <td className="border-b border-slate-100 px-3 py-1.5 font-mono text-[11px] text-slate-600">{(e.tables ?? []).join(', ') || '—'}</td>
                <td className="border-b border-slate-100 px-3 py-1.5 font-mono tnum">{e.row_count}</td>
                <td className="border-b border-slate-100 px-3 py-1.5 font-mono tnum">{Number(e.latency_ms ?? 0).toFixed(1)} ms</td>
                <td className="max-w-[360px] truncate border-b border-slate-100 px-3 py-1.5 font-mono text-[11px] text-slate-500" title={e.original_query}>{e.original_query}</td>
              </tr>
            ))}
            {logs.length === 0 && (
              <tr><td colSpan={7} className="px-3 py-6 text-center text-slate-400">No audit entries recorded yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </Card>
    </div>
  )
}

function ChainStrip({ audit }: { audit: AuditVerify }) {
  const total = audit.total_entries
  if (total === 0) return null
  const shown = Math.min(total, 32)
  // Show the most recent `shown` links; mark the broken one only if it falls inside the window.
  const start = total - shown + 1
  return (
    <div>
      <div className="label mb-1.5">Chain (latest {shown} of {total.toLocaleString()} links)</div>
      <div className="flex flex-wrap items-center gap-0.5">
        {Array.from({ length: shown }, (_, i) => {
          const n = start + i
          const broken = audit.broken_index !== null && n === audit.broken_index
          const after = audit.broken_index !== null && n > audit.broken_index
          return (
            <span key={n} title={`Entry #${n}`}
              className={`h-4 w-2.5 rounded-[1px] ${broken ? 'bg-red-600' : after ? 'bg-red-200' : 'bg-emerald-500'}`} />
          )
        })}
      </div>
    </div>
  )
}
