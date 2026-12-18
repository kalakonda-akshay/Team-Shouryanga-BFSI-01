import { useCallback, useEffect, useState } from 'react'
import { Bot, Play, ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react'
import { useSession } from '../context/Session'
import { api } from '../lib/api'
import type { AgentReport, AgentsRunResponse } from '../lib/types'
import { Card, ErrorPanel, Spinner } from '../components/ui'

const AGENT_META: Record<string, { title: string; role: string }> = {
  'Discovery & Drift Agent': { title: 'Discovery & Drift Agent', role: 'Monitors schema drift & unscanned columns' },
  'Policy Steward Agent': { title: 'Policy Steward Agent', role: 'Checks policy completeness & fail-closed defaults' },
  'Red-Team & Leak-Check Agent': { title: 'Red-Team & Leak-Check Agent', role: 'Probes gateway with automated bypass & leak attacks' },
  'Audit & Break-Glass Watcher Agent': { title: 'Audit & Break-Glass Watcher Agent', role: 'Verifies SHA-256 hash chain & anomaly patterns' },
}

function statusStyle(status: AgentReport['status']) {
  if (status === 'ok') return { cls: 'border-emerald-300 bg-emerald-50 text-emerald-700', Icon: ShieldCheck, label: 'PASS' }
  if (status === 'warning') return { cls: 'border-amber-300 bg-amber-50 text-amber-800', Icon: AlertTriangle, label: 'WARNING' }
  return { cls: 'border-red-300 bg-red-50 text-red-700', Icon: ShieldAlert, label: 'ALERT' }
}

export function AgentsView() {
  const s = useSession()
  const [limit, setLimit] = useState(10)
  const [data, setData] = useState<AgentsRunResponse | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const runAgents = useCallback(async () => {
    if (!s.token) return
    setBusy(true)
    setErr(null)
    const r = await api.agentsRun(s.backend, limit, s.token)
    if (r.ok) { setData(r.data); s.setAgentStatus(r.data.overall_status) }
    else { setData(null); setErr(r.error) }
    setBusy(false)
  }, [s.backend, limit, s.token]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => { if (s.token) runAgents() }, [s.backend, s.token]) // eslint-disable-line react-hooks/exhaustive-deps

  const overall = data ? statusStyle(data.overall_status) : null

  return (
    <div className="space-y-4">
      <div className="card flex flex-wrap items-center gap-4 p-3.5">
        <div className="flex items-center gap-2.5">
          <span className="flex h-9 w-9 items-center justify-center rounded bg-navy-900 text-saffron-400">
            <Bot className="h-[18px] w-[18px]" />
          </span>
          <div>
            <div className="text-[13.5px] font-semibold text-slate-900">Autonomous Governance Orchestrator</div>
            <div className="text-[11.5px] text-slate-500">Runs all 4 deterministic agents against <span className="font-mono">{s.backend}</span> without calling external APIs.</div>
          </div>
        </div>
        <div className="ml-auto flex items-center gap-2">
          <label htmlFor="agent-sample-limit" className="label">Sample / table</label>
          <input
            id="agent-sample-limit"
            aria-label="Sample rows per table"
            type="number"
            min={1}
            max={100}
            className="input !w-16 tnum"
            value={limit}
            onChange={(e) => setLimit(Math.max(1, Math.min(100, Number(e.target.value) || 1)))}
          />
          <button
            type="button"
            onClick={() => s.setWatchdogOn(!s.watchdogOn)}
            aria-pressed={s.watchdogOn}
            className={s.watchdogOn ? 'btn-dark' : 'btn-ghost'}
            title="Auto-run all 4 agents every 30 seconds"
          >
            <span className={`h-2 w-2 rounded-full ${s.watchdogOn ? 'bg-emerald-400 animate-pulse' : 'bg-slate-400'}`} />
            Watchdog {s.watchdogOn ? 'ON' : 'OFF'}
          </button>
          <button className="btn-primary" onClick={runAgents} disabled={busy}>
            {busy ? <Spinner className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5 fill-current" />} Run All Agents
          </button>
        </div>
      </div>

      {err && <ErrorPanel title="Agent orchestrator failed">{err}</ErrorPanel>}

      {busy && !data && (
        <div className="flex items-center gap-2 p-6 text-[13px] text-slate-500"><Spinner /> Running Discovery, Policy Steward, Red-Team and Audit Watcher agents…</div>
      )}

      {data && overall && (
        <>
          <div className={`flex items-center gap-3 rounded-lg border px-4 py-3 ${overall.cls}`}>
            <overall.Icon className="h-5 w-5 shrink-0" />
            <div className="text-[13px] font-semibold">
              Overall Swarm Status: <span className="font-mono uppercase">{data.overall_status}</span> · {data.agents.length} agents completed
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            {data.agents.map((a) => {
              const meta = AGENT_META[a.agent_name] ?? { title: a.agent_name, role: 'Autonomous governance agent' }
              const st = statusStyle(a.status)
              const entries = Object.entries(a.details ?? {})
              return (
                <Card
                  key={a.agent_name}
                  title={meta.title}
                  subtitle={meta.role}
                  right={
                    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10.5px] font-semibold ${st.cls}`}>
                      <st.Icon className="h-3 w-3" /> {st.label}
                    </span>
                  }
                >
                  <div className="space-y-3 p-4">
                    <p className="text-[12.5px] font-medium text-slate-800">{a.summary}</p>
                    {entries.length > 0 && (
                      <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
                        <div className="label mb-1.5">Findings</div>
                        <dl className="grid grid-cols-1 gap-1.5 text-[11.5px] sm:grid-cols-2">
                          {entries.map(([k, v]) => (
                            <div key={k} className="flex flex-col rounded bg-white px-2.5 py-1.5 ring-1 ring-slate-200/70">
                              <dt className="font-mono text-[10px] text-slate-500">{k}</dt>
                              <dd className="mt-0.5 break-all font-mono text-[11.5px] font-semibold text-slate-900">
                                {typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v)}
                              </dd>
                            </div>
                          ))}
                        </dl>
                      </div>
                    )}
                  </div>
                </Card>
              )
            })}
          </div>
        </>
      )}
    </div>
  )
}
