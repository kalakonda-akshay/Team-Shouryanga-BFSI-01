import { Bot, Crosshair, FileCheck2, Landmark, Tags, Terminal, X, type LucideIcon } from 'lucide-react'
import { useSession } from '../context/Session'
import { API_DISPLAY } from '../lib/api'

export type ViewId = 'query' | 'hack' | 'catalog' | 'proof' | 'agents'

const GROUPS: { label: string; items: { id: ViewId; label: string; sub: string; icon: LucideIcon }[] }[] = [
  { label: 'Workbench', items: [{ id: 'query', label: 'Query & Compare', sub: 'One SQL · three roles', icon: Terminal }] },
  { label: 'Governance', items: [{ id: 'catalog', label: 'Tag Catalog', sub: 'PII tags · policy matrix', icon: Tags }] },
  {
    label: 'Assurance',
    items: [
      { id: 'hack', label: 'Try to Hack It', sub: 'Red-team sandbox', icon: Crosshair },
      { id: 'agents', label: 'Autonomous Agents', sub: '4-agent governance swarm', icon: Bot },
      { id: 'proof', label: 'Compliance Proof', sub: 'Leak score · audit chain', icon: FileCheck2 },
    ],
  },
]

export function Sidebar({ view, onChange, open = false, onClose }: {
  view: ViewId; onChange: (v: ViewId) => void; open?: boolean; onClose?: () => void
}) {
  const { health, alarms, agentStatus, watchdogOn } = useSession()
  const hs = health === 'online' ? ['bg-emerald-500', 'Gateway online'] : health === 'offline' ? ['bg-red-500', 'Gateway unreachable'] : ['bg-slate-500 animate-pulse', 'Checking gateway…']

  return (
    <>
      {open && <div className="fixed inset-0 z-30 bg-navy-950/60 lg:hidden" onClick={onClose} />}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-[248px] shrink-0 flex-col bg-navy-950 text-slate-300 transition-transform duration-200 lg:static lg:translate-x-0 ${open ? 'translate-x-0' : '-translate-x-full'}`}
      >
        <div className="flex h-[56px] items-center gap-2.5 border-b border-white/[0.06] px-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-[3px] bg-saffron-500">
            <Landmark className="h-[17px] w-[17px] text-navy-950" strokeWidth={2.4} />
          </div>
          <div className="min-w-0 leading-none">
            <div className="text-[14px] font-semibold tracking-[-0.01em] text-white">Saffron Bank</div>
            <div className="mt-1 text-[10px] font-medium uppercase tracking-[0.12em] text-saffron-400">SQL Masking Gateway</div>
          </div>
          <button onClick={onClose} aria-label="Close navigation" className="ml-auto rounded p-1 text-slate-400 hover:bg-white/5 hover:text-white lg:hidden"><X className="h-4 w-4" /></button>
        </div>

        <nav className="flex-1 overflow-y-auto px-2 py-3" aria-label="Primary">
          {GROUPS.map((g) => (
            <div key={g.label} className="mb-4">
              <div className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{g.label}</div>
              <ul className="space-y-px">
                {g.items.map(({ id, label, sub, icon: Icon }) => {
                  const active = id === view
                  return (
                    <li key={id}>
                      <button
                        onClick={() => { onChange(id); onClose?.() }}
                        aria-current={active ? 'page' : undefined}
                        className={`group relative flex w-full items-center gap-2.5 rounded-[3px] py-2 pl-3 pr-2.5 text-left transition-colors duration-150 focus:outline-none focus-visible:ring-1 focus-visible:ring-saffron-500/70 ${active ? 'bg-white/[0.06] text-white' : 'text-slate-400 hover:bg-white/[0.03] hover:text-slate-100'}`}
                      >
                        <span className={`absolute inset-y-1.5 left-0 w-[2px] rounded-full transition-colors ${active ? 'bg-saffron-500' : 'bg-transparent group-hover:bg-white/15'}`} />
                        <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-saffron-400' : 'text-slate-500 group-hover:text-slate-300'}`} strokeWidth={1.75} />
                        <span className="min-w-0 leading-tight">
                          <span className="block text-[12.5px] font-medium">{label}</span>
                          <span className={`block truncate text-[10.5px] ${active ? 'text-slate-400' : 'text-slate-500'}`}>{sub}</span>
                        </span>
                        {id === 'catalog' && alarms.length > 0 && (
                          <span title={`${alarms.length} unscanned column alarm(s)`} className="ml-auto rounded-sm bg-red-600 px-1.5 py-px font-mono text-[10px] font-semibold text-white tnum">{alarms.length}</span>
                        )}
                        {id === 'agents' && (agentStatus || watchdogOn) && (
                          <span
                            title={`Agent swarm status: ${agentStatus ?? 'watchdog active'}`}
                            className={`ml-auto rounded-sm px-1.5 py-px font-mono text-[9.5px] font-semibold uppercase ${
                              agentStatus === 'alert'
                                ? 'bg-red-600 text-white'
                                : agentStatus === 'warning'
                                  ? 'bg-amber-500 text-navy-950'
                                  : 'bg-emerald-600 text-white'
                            }`}
                          >
                            {agentStatus === 'warning' ? 'WARN' : agentStatus === 'alert' ? 'ALERT' : 'OK'}
                          </span>
                        )}
                      </button>
                    </li>
                  )
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="border-t border-white/[0.06] px-4 py-3">
          <div className="flex items-center gap-2 text-[11.5px] font-medium text-slate-300">
            <span className={`h-1.5 w-1.5 rounded-full ${hs[0]}`} /> {hs[1]}
          </div>
          <div className="mt-1 truncate font-mono text-[10.5px] text-slate-500" title={API_DISPLAY}>{API_DISPLAY}</div>
          <div className="mt-2.5 border-t border-white/[0.06] pt-2.5 text-[10px] leading-snug text-slate-500">
            ZENITH 2K26 · BFSI-01<br />PII is masked inside the query, not after it.
          </div>
        </div>
      </aside>
    </>
  )
}
