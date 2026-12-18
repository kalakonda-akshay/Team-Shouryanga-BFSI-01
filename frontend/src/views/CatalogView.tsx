import { useEffect, useMemo, useState } from 'react'
import { RefreshCw, Search } from 'lucide-react'
import { useSession } from '../context/Session'
import { api } from '../lib/api'
import { ROLES, TAGS } from '../lib/config'
import type { PolicyDoc, Tag } from '../lib/types'
import { ActionBadge, Card, ErrorPanel, Spinner, TagBadge } from '../components/ui'

const KPI_STYLE: Record<string, string> = {
  TOTAL: 'text-slate-900',
  PII_HIGH: 'text-red-600',
  PII_MEDIUM: 'text-amber-600',
  FINANCIAL_CONFIDENTIAL: 'text-navy-800',
  FREE_TEXT: 'text-slate-600',
  NONE: 'text-slate-500',
}

export function CatalogView() {
  const s = useSession()
  const [q, setQ] = useState('')
  const [tag, setTag] = useState<Tag | 'ALL'>('ALL')
  const [table, setTable] = useState('ALL')
  const [policy, setPolicy] = useState<PolicyDoc | null>(null)
  const [policyErr, setPolicyErr] = useState<string | null>(null)
  const [refreshing, setRefreshing] = useState(false)

  const [rescanning, setRescanning] = useState(false)
  const [editing, setEditing] = useState<{ table: string; column: string; tag: Tag; sub_type: string } | null>(null)
  const [savingOverride, setSavingOverride] = useState(false)
  const [editPolicy, setEditPolicy] = useState(false)
  const [savingPolicy, setSavingPolicy] = useState<string | null>(null)

  async function changePolicyAction(roleName: string, tagName: Tag, action: string) {
    const authTok = s.ownerToken ?? s.token
    if (!authTok) return
    const key = `${roleName}.${tagName}`
    setSavingPolicy(key)
    const r = await api.updatePolicy(authTok, { role: roleName, tag: tagName, action })
    setSavingPolicy(null)
    if (r.ok) {
      const p = await api.policy(authTok)
      if (p.ok) setPolicy(p.data)
    }
  }

  useEffect(() => {
    if (!s.token) return
    api.policy(s.token).then((r) => (r.ok ? setPolicy(r.data) : setPolicyErr(r.error)))
  }, [s.token])

  const rows = useMemo(() => {
    const out: { table: string; column: string; data_type: string; tag: Tag; sub_type: string; confidence: number; reason: string; overridden: boolean }[] = []
    const t = s.catalog?.catalog.tables ?? {}
    for (const [tn, td] of Object.entries(t)) for (const [cn, m] of Object.entries(td.columns)) out.push({ table: tn, column: cn, ...m })
    return out
  }, [s.catalog])

  const counts = useMemo(() => {
    const c: Record<string, number> = { TOTAL: rows.length, PII_HIGH: 0, PII_MEDIUM: 0, FINANCIAL_CONFIDENTIAL: 0, FREE_TEXT: 0, NONE: 0 }
    for (const r of rows) c[r.tag] = (c[r.tag] ?? 0) + 1
    return c
  }, [rows])

  const tableNames = useMemo(() => Array.from(new Set(rows.map((r) => r.table))), [rows])
  const filtered = rows.filter((r) => {
    if (tag !== 'ALL' && r.tag !== tag) return false
    if (table !== 'ALL' && r.table !== table) return false
    const n = q.trim().toLowerCase()
    return !n || `${r.table} ${r.column} ${r.sub_type} ${r.reason}`.toLowerCase().includes(n)
  })

  async function refresh() {
    setRefreshing(true)
    await s.refreshCatalog()
    setRefreshing(false)
  }

  async function rescan() {
    setRescanning(true)
    await s.rescanCatalog()
    setRescanning(false)
  }

  async function saveOverride() {
    const authTok = s.ownerToken ?? s.token
    if (!editing || !authTok) return
    setSavingOverride(true)
    const r = await api.overrideCatalog(authTok, {
      table: editing.table,
      column: editing.column,
      tag: editing.tag,
      sub_type: editing.sub_type,
      reason: 'Manual override from Catalog UI',
    })
    setSavingOverride(false)
    if (r.ok) {
      setEditing(null)
      await s.refreshCatalog()
    }
  }

  if (s.catalogError && !s.catalog) return <ErrorPanel title="Catalog unavailable">{s.catalogError}</ErrorPanel>
  if (!s.catalog) return <div className="flex items-center gap-2 text-[13px] text-slate-500"><Spinner /> Loading catalog from GET /catalog?backend={s.backend}…</div>

  const kpis: [string, string][] = [
    ['TOTAL', 'Total Columns'], ['PII_HIGH', 'PII_HIGH'], ['PII_MEDIUM', 'PII_MEDIUM'],
    ['FINANCIAL_CONFIDENTIAL', 'FINANCIAL_CONFIDENTIAL'], ['FREE_TEXT', 'FREE_TEXT'], ['NONE', 'NONE'],
  ]

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {kpis.map(([k, label]) => (
          <button key={k} onClick={() => k !== 'TOTAL' && setTag(tag === k ? 'ALL' : (k as Tag))}
            className={`card relative overflow-hidden px-3.5 py-2.5 text-left transition-colors ${tag === k ? '!border-saffron-500' : 'hover:border-slate-300'}`}>
            <span className={`absolute inset-x-0 top-0 h-[2px] ${tag === k ? 'bg-saffron-500' : 'bg-transparent'}`} />
            <div className="label truncate">{label}</div>
            <div className={`mt-1 text-[24px] font-semibold leading-none tnum ${KPI_STYLE[k]}`}>{counts[k] ?? 0}</div>
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-4 2xl:grid-cols-[minmax(0,1fr)_380px]">
        <Card
          title="PII Tag Catalog"
          subtitle={<>
            {s.catalog.catalog.tables ? Object.keys(s.catalog.catalog.tables).length : 0} tables · dialect <span className="font-mono">{s.catalog.catalog.dialect}</span>
            {s.catalog.catalog.scanned_at && <> · scanned <span className="font-mono tnum">{s.catalog.catalog.scanned_at.replace('T', ' ').slice(0, 19)} UTC</span></>}
          </>}
          right={
            <div className="flex items-center gap-2">
              <button className="btn-ghost" onClick={refresh} disabled={refreshing || rescanning}>{refreshing ? <Spinner className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />} Refresh</button>
              {s.hasToken && (
                <button className="btn-dark" onClick={rescan} disabled={rescanning || refreshing}>{rescanning ? <Spinner className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />} Rescan DB</button>
              )}
            </div>
          }
        >
          <div className="flex flex-wrap items-center gap-2 border-b border-slate-100 px-4 py-2.5">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input aria-label="Search catalog columns" className="input !pl-8" placeholder="Search table, column, sub-type, reason…" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <select aria-label="Filter by table" className="input !w-auto" value={table} onChange={(e) => setTable(e.target.value)}>
              <option value="ALL">All tables</option>
              {tableNames.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
            <select aria-label="Filter by PII tag" className="input !w-auto" value={tag} onChange={(e) => setTag(e.target.value as Tag | 'ALL')}>
              <option value="ALL">All tags</option>
              {TAGS.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
            <span className="text-[11.5px] text-slate-500 tnum">{filtered.length} / {rows.length}</span>
          </div>
          {editing && (
            <div className="flex flex-wrap items-center gap-2 border-b border-amber-200 bg-amber-50/90 px-4 py-2 text-[12px]">
              <span className="font-mono font-semibold text-amber-900">{editing.table}.{editing.column}</span>
              <select aria-label="Override PII tag" className="input !w-auto" value={editing.tag} onChange={(e) => setEditing({ ...editing, tag: e.target.value as Tag })}>
                {TAGS.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
              <input aria-label="Override sub-type" className="input !w-36 font-mono" value={editing.sub_type} onChange={(e) => setEditing({ ...editing, sub_type: e.target.value })} placeholder="sub_type" />
              <button className="btn-primary !py-1 !text-[11px]" onClick={saveOverride} disabled={savingOverride}>
                {savingOverride ? 'Saving…' : 'Save Override'}
              </button>
              <button className="btn-ghost !py-1 !text-[11px]" onClick={() => setEditing(null)}>Cancel</button>
            </div>
          )}
          <div className="max-h-[640px] overflow-auto">
            <table className="w-full border-separate border-spacing-0 text-left text-[12px]">
              <thead>
                <tr className="text-[10.5px] uppercase tracking-wider text-slate-500">
                  {['Table', 'Column', 'Type', 'Tag', 'Sub-type', 'Confidence', 'Reason', ''].map((h) => (
                    <th key={h} className="sticky top-0 z-10 border-b border-slate-200 bg-slate-50 px-3 py-2 font-semibold">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filtered.map((r) => {
                  const pct = Math.round(r.confidence * 100)
                  return (
                    <tr key={`${r.table}.${r.column}`} className="hover:bg-slate-50/70">
                      <td className="border-b border-slate-100 px-3 py-1.5 font-mono text-[11.5px] text-slate-600">{r.table}</td>
                      <td className="border-b border-slate-100 px-3 py-1.5 font-mono text-[11.5px] font-semibold text-slate-900">
                        {r.column}{r.overridden && <span className="ml-1.5 rounded bg-slate-200 px-1 text-[9px] font-sans font-semibold text-slate-600">OVERRIDE</span>}
                      </td>
                      <td className="border-b border-slate-100 px-3 py-1.5 font-mono text-[11px] text-slate-500">{r.data_type}</td>
                      <td className="border-b border-slate-100 px-3 py-1.5"><TagBadge tag={r.tag} /></td>
                      <td className="border-b border-slate-100 px-3 py-1.5 font-mono text-[11.5px] text-slate-600">{r.sub_type}</td>
                      <td className="border-b border-slate-100 px-3 py-1.5">
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-200">
                            <div className={`h-full rounded-full ${pct >= 90 ? 'bg-emerald-500' : pct >= 70 ? 'bg-saffron-500' : 'bg-red-500'}`} style={{ width: `${pct}%` }} />
                          </div>
                          <span className="font-mono text-[11px] text-slate-600 tnum">{pct}%</span>
                        </div>
                      </td>
                      <td className="max-w-[320px] border-b border-slate-100 px-3 py-1.5 text-[11.5px] text-slate-500"><span className="line-clamp-2" title={r.reason}>{r.reason}</span></td>
                      <td className="border-b border-slate-100 px-2 py-1.5 text-right">
                        {s.hasToken && (
                          <button
                            onClick={() => setEditing({ table: r.table, column: r.column, tag: r.tag, sub_type: r.sub_type })}
                            className="rounded border border-slate-200 bg-white px-2 py-0.5 text-[10.5px] font-medium text-slate-600 hover:border-saffron-500 hover:text-slate-900"
                          >
                            Edit
                          </button>
                        )}
                      </td>
                    </tr>
                  )
                })}
                {!filtered.length && <tr><td colSpan={7} className="px-3 py-8 text-center text-slate-400">No columns match the filters.</td></tr>}
              </tbody>
            </table>
          </div>
        </Card>

        <Card
          title="Role × Tag Policy Matrix"
          subtitle={<>Live from <span className="font-mono">config/policy.yaml</span></>}
          right={s.hasToken ? (
            <button className={editPolicy ? 'btn-primary !py-1 !text-[11px]' : 'btn-ghost !py-1 !text-[11px]'} onClick={() => setEditPolicy((v) => !v)}>
              {editPolicy ? 'Done Editing' : 'Edit Rules'}
            </button>
          ) : undefined}
          className="self-start"
        >
          {policyErr && <div className="p-3"><ErrorPanel title="Policy unavailable">{policyErr}</ErrorPanel></div>}
          {!policy && !policyErr && <div className="flex items-center gap-2 p-4 text-[12.5px] text-slate-500"><Spinner /> Loading policy…</div>}
          {policy && (
            <div className="overflow-x-auto">
              <table className="w-full border-separate border-spacing-0 text-left text-[11px] sm:text-[12px]">
                <thead>
                  <tr>
                    <th className="border-b border-slate-200 bg-slate-50 px-2 py-2 text-[10px] font-semibold uppercase tracking-wider text-slate-500 sm:px-3 sm:text-[10.5px]">Tag</th>
                    {ROLES.map((r) => <th key={r} className="border-b border-slate-200 bg-slate-50 px-2 py-2 text-[10px] font-semibold uppercase tracking-wider text-slate-500 sm:px-3 sm:text-[10.5px]">{r}</th>)}
                  </tr>
                </thead>
                <tbody>
                  {TAGS.map((t) => {
                    const regMap: Record<Tag, string> = {
                      PII_HIGH: 'DPDP §8 · RBI KYC / Aadhaar Act',
                      PII_MEDIUM: 'DPDP §4 Data Minimization',
                      FINANCIAL_CONFIDENTIAL: 'RBI Cyber Framework · PCI-DSS',
                      FREE_TEXT: 'DPDP §8(5) Unstructured Scrub',
                      NONE: 'Non-sensitive operational field',
                    }
                    return (
                    <tr key={t}>
                      <td className="border-b border-slate-100 px-2 py-2 sm:px-3 sm:py-2.5">
                        <TagBadge tag={t} />
                        <div className="mt-1 hidden text-[10px] text-slate-400 sm:block">{regMap[t]}</div>
                      </td>
                      {ROLES.map((r) => {
                        const rp = policy.roles[r]
                        const tp = rp?.tags?.[t]
                        const action = tp?.default ?? rp?.default ?? 'redact'
                        return (
                          <td key={r} className="border-b border-slate-100 px-2 py-2 align-top sm:px-3 sm:py-2.5">
                            {editPolicy ? (
                              <select
                                aria-label={`Policy action for ${r} ${t}`}
                                disabled={savingPolicy === `${r}.${t}`}
                                value={action}
                                onChange={(e) => changePolicyAction(r, t, e.target.value)}
                                className="input !w-auto !py-0.5 !text-[11px] font-mono"
                              >
                                {['show', 'partial', 'hash', 'band', 'scrub', 'redact'].map((act) => (
                                  <option key={act} value={act}>{act}</option>
                                ))}
                              </select>
                            ) : (
                              <ActionBadge action={action} />
                            )}
                            {tp?.sub_types && Object.entries(tp.sub_types).map(([st, a]) => (
                              <div key={st} className="mt-1 flex items-center gap-1 text-[10.5px] text-slate-500">
                                <span className="font-mono">{st}</span>→<ActionBadge action={a} />
                              </div>
                            ))}
                          </td>
                        )
                      })}
                    </tr>
                  )})}
                </tbody>
              </table>
              <div className="border-t border-slate-100 px-3 py-2 text-[10.5px] leading-snug text-slate-500">
                Unlisted role/tag combinations fall back to the role default; unknown roles and tags default to <b>redact</b> (fail-closed).
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  )
}
