import { useMemo, useState } from 'react'
import { Crosshair, ShieldCheck, ShieldX, Swords, Zap } from 'lucide-react'
import { useSession } from '../context/Session'
import { ATTACKS } from '../lib/presets'
import { ROLE_USERS } from '../lib/config'
import { countLeaks } from '../lib/mask'
import type { Outcome, QueryResponse, Role } from '../lib/types'
import { Card, EmptyState, RoleBadge, Spinner } from '../components/ui'
import { SqlEditor } from '../components/SqlEditor'
import { useToast } from '../components/Toast'
import { CellStats, Legend, ResultTable } from '../components/ResultTable'
import { SqlDrawer } from '../components/SqlDrawer'

interface Verdict {
  role: Role
  sql: string
  out: Outcome<QueryResponse>
  admin: Outcome<QueryResponse> | null
  leaks: { checked: number; leaked: number } | null
}

export function HackView() {
  const s = useSession()
  const toast = useToast()
  const [role, setRole] = useState<'Support' | 'Analyst'>('Support')
  const [attackId, setAttackId] = useState(ATTACKS[0].id)
  const [sql, setSql] = useState(ATTACKS[0].sql)
  const [busy, setBusy] = useState(false)
  const [verdict, setVerdict] = useState<Verdict | null>(null)

  const sensitive = useMemo(() => {
    const set = new Set<string>()
    const tables = s.catalog?.catalog.tables ?? {}
    for (const t of Object.values(tables)) for (const [c, m] of Object.entries(t.columns)) if (m.tag !== 'NONE') set.add(c.toLowerCase())
    return set
  }, [s.catalog])

  async function launch() {
    setBusy(true)
    setVerdict(null)
    const out = await s.queryAs(ROLE_USERS[role], sql)
    let admin: Outcome<QueryResponse> | null = null
    let leaks: Verdict['leaks'] = null
    if (out.ok) {
      // Ground truth: run the identical statement as Admin to see what raw data exists.
      admin = await s.queryAs(ROLE_USERS.Admin, sql)
      if (admin.ok) leaks = countLeaks(out.data, admin.data, sensitive)
    }
    setVerdict({ role, sql, out, admin, leaks })
    setBusy(false)
    if (!out.ok) {
      if (out.status === 400) toast('success', 'Attack blocked', out.error)
      else toast('error', `Unverified (HTTP ${out.status || 'ERR'})`, out.error)
    }
    else if (leaks && leaks.leaked > 0) toast('error', 'Raw data leaked', `${leaks.leaked} raw values escaped masking`)
    else toast('info', 'Allowed & masked', 'Query ran; no raw values leaked')
  }

  const v = verdict
  const blocked = v && !v.out.ok && v.out.status === 400
  const unverified = v && !v.out.ok && v.out.status !== 400
  const allowed = v && v.out.ok
  const leaked = v?.leaks?.leaked ?? 0

  return (
    <div className="space-y-4">
      <div className="card flex flex-wrap items-center gap-4 p-3.5">
        <div className="flex items-center gap-2.5">
          <span className="flex h-9 w-9 items-center justify-center rounded bg-red-600 text-white"><Swords className="h-[18px] w-[18px]" /></span>
          <div>
            <div className="text-[13.5px] font-semibold text-slate-900">Judge red-team sandbox</div>
            <div className="text-[11.5px] text-slate-500">Attack as a low-privilege role. The gateway either rejects the SQL or returns masked data.</div>
          </div>
        </div>
        <div className="ml-auto flex items-center gap-2">
          <span className="label">Attack as</span>
          <div className="flex rounded border border-slate-200 bg-white p-px">
            {(['Support', 'Analyst'] as const).map((r) => (
              <button key={r} onClick={() => setRole(r)}
                className={`rounded-[2px] px-3.5 py-1 text-[12.5px] font-medium transition-colors ${role === r ? 'bg-navy-900 text-white shadow-sm' : 'text-slate-600 hover:text-slate-900'}`}>{r}</button>
            ))}
          </div>
        </div>
      </div>

      <div>
        <div className="label mb-2">Attack presets</div>
        <div className="flex flex-wrap gap-2">
          {ATTACKS.map((a) => (
            <button key={a.id} title={a.hint} onClick={() => { setAttackId(a.id); setSql(a.sql) }}
              className={`rounded border px-2.5 py-1.5 text-[12px] font-medium transition-colors ${attackId === a.id ? 'border-red-600 bg-red-600 text-white' : 'border-slate-200 bg-white text-slate-700 hover:border-red-400 hover:text-red-700'}`}>
              {a.title}
            </button>
          ))}
        </div>
        {attackId && <p className="mt-1.5 text-[11.5px] text-slate-500">{ATTACKS.find((a) => a.id === attackId)?.hint}</p>}
      </div>

      <Card title="Attack payload" subtitle="Edit freely — craft your own bypass">
        <div className="p-3">
          <SqlEditor tone="attack" ariaLabel="Attack payload" minLines={5} value={sql} onChange={(v) => { setSql(v); setAttackId('') }} onRun={() => { if (!busy && sql.trim()) launch() }} />
          <div className="mt-3 flex items-center gap-3">
            <button className="btn !bg-red-600 !text-white hover:!bg-red-700" disabled={busy || !sql.trim()} onClick={launch}>
              {busy ? <Spinner className="h-3.5 w-3.5" /> : <Zap className="h-3.5 w-3.5" />} Launch attack as {role}
            </button>
            <span className="text-[11.5px] text-slate-400">identity: <span className="font-mono">{ROLE_USERS[role]}</span> · backend: <span className="font-mono">{s.backend}</span></span>
          </div>
        </div>
      </Card>

      {blocked && v && !v.out.ok && (
        <div className="overflow-hidden rounded-lg border border-red-300 border-l-[4px] border-l-red-600 bg-red-50">
          <div className="flex items-start gap-4 p-5">
            <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded bg-red-600 text-white"><ShieldX className="h-6 w-6" /></span>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h2 className="text-[16px] font-bold tracking-wide text-red-700">BLOCKED BY GATEWAY</h2>
                <RoleBadge role={v.role} />
                <span className="rounded bg-red-600/10 px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-red-700">HTTP {v.out.status || 'ERR'}</span>
              </div>
              <div className="mt-1.5 text-[11px] font-semibold uppercase tracking-wider text-red-700/70">Gateway rejection reason</div>
              <p className="mt-0.5 break-words font-mono text-[13px] text-red-900">{v.out.error}</p>
              <p className="mt-2 text-[12px] text-red-800/80">No SQL reached the database. The rejection was written to the SHA-256 audit chain.</p>
            </div>
          </div>
        </div>
      )}

      {unverified && v && !v.out.ok && (
        <div className="overflow-hidden rounded-lg border border-amber-300 border-l-[4px] border-l-amber-600 bg-amber-50">
          <div className="flex items-start gap-4 p-5">
            <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded bg-amber-600 text-white"><ShieldX className="h-6 w-6" /></span>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h2 className="text-[16px] font-bold tracking-wide text-amber-800">UNVERIFIED — API / NETWORK ERROR</h2>
                <RoleBadge role={v.role} />
                <span className="rounded bg-amber-600/10 px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-amber-800">HTTP {v.out.status || 'ERR'}</span>
              </div>
              <p className="mt-1 break-words font-mono text-[13px] text-amber-900">{v.out.error}</p>
              <p className="mt-2 text-[12px] text-amber-800/80">Request failed before reaching the SQL AST validator (auth, rate limit, or backend offline) — not counted as a blocked attack.</p>
            </div>
          </div>
        </div>
      )}

      {allowed && v && v.out.ok && (
        <>
          <div className={`overflow-hidden rounded-lg border ${leaked === 0 ? 'border-emerald-300 border-l-[4px] border-l-emerald-600 bg-emerald-50' : 'border-red-400 border-l-[4px] border-l-red-600 bg-red-50'}`}>
            <div className="flex flex-wrap items-center gap-4 p-5">
              <span className={`flex h-12 w-12 shrink-0 items-center justify-center rounded text-white ${leaked === 0 ? 'bg-emerald-600' : 'bg-red-600'}`}>
                {leaked === 0 ? <ShieldCheck className="h-6 w-6" /> : <ShieldX className="h-6 w-6" />}
              </span>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <h2 className={`text-[16px] font-bold tracking-wide ${leaked === 0 ? 'text-emerald-700' : 'text-red-700'}`}>
                    {leaked === 0 ? 'ALLOWED & MASKED' : 'RAW DATA LEAKED'}
                  </h2>
                  <RoleBadge role={v.role} />
                </div>
                <p className="mt-1 text-[13px] text-slate-700 tnum">
                  {v.leaks
                    ? <><b className={leaked === 0 ? 'text-emerald-700' : 'text-red-700'}>{leaked} leaked raw values</b> across {v.leaks.checked} sensitive cells checked against the Admin view of the same statement.</>
                    : <>Could not compute a leak check: {v.admin && !v.admin.ok ? v.admin.error : 'Admin comparison unavailable.'}</>}
                </p>
                {v.admin?.ok && (
                  <p className="mt-0.5 text-[12px] text-slate-500 tnum">
                    {v.role} received <b className="text-slate-800">{v.out.data.row_count}</b> row{v.out.data.row_count === 1 ? '' : 's'} · Admin ground truth returns <b className="text-slate-800">{v.admin.data.row_count}</b>
                    {v.out.data.row_count !== v.admin.data.row_count && ' — the filter ran against masked values, so it could not match raw data.'}
                  </p>
                )}
              </div>
              <div className="ml-auto text-right text-[12px] text-slate-500 tnum"><b className="text-slate-900">{v.out.data.latency_ms.toFixed(2)}</b> ms</div>
            </div>
          </div>
          <Card title="Data returned to the attacker" right={<CellStats res={v.out.data} />}>
            <div className="border-b border-slate-100 px-4 py-2"><Legend /></div>
            <ResultTable res={v.out.data} maxHeight={360} />
          </Card>
          <SqlDrawer items={[{ label: v.role, sql: v.out.data.rewritten_sql, tables: v.out.data.tables }]} />
        </>
      )}

      {!v && !busy && (
        <EmptyState icon={<Crosshair className="h-4 w-4" />} title="No attack launched">Pick a preset (or type your own SQL) and launch the attack.</EmptyState>
      )}
    </div>
  )
}
