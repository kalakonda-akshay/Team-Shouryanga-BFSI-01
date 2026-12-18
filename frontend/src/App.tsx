import { useEffect, useState } from 'react'
import { LogOut } from 'lucide-react'
import { SessionProvider } from './context/Session'
import { Sidebar, type ViewId } from './components/Sidebar'
import { TopBar } from './components/TopBar'
import { ToastProvider } from './components/Toast'
import { LoginPage } from './components/LoginPage'
import { api } from './lib/api'
import { QueryView } from './views/QueryView'
import { HackView } from './views/HackView'
import { CatalogView } from './views/CatalogView'
import { ComplianceView } from './views/ComplianceView'
import { AgentsView } from './views/AgentsView'

const TITLES: Record<ViewId, [string, string]> = {
  query: ['Query & 3-Role Comparison', 'Run one statement as Admin, Support and Analyst and see exactly what each role is allowed to see.'],
  hack: ['Try to Hack It', 'Judge red-team sandbox: every attack goes through the real gateway.'],
  catalog: ['PII Tag Catalog & Policy Matrix', 'What the scanner found, and what each role is allowed to see for every tag.'],
  agents: ['Autonomous Governance Agents', 'Discovery, Policy Steward, Red-Team and Audit Watcher agents running deterministically on your gateway.'],
  proof: ['Compliance Proof', 'Automated leak score, tamper-evident audit chain, and live sanitized audit log.'],
}

export default function App() {
  const [ownerToken, setOwnerToken] = useState<string | null>(null)
  const [view, setView] = useState<ViewId>('query')
  const [nav, setNav] = useState(false)
  const [title, sub] = TITLES[view]

  useEffect(() => {
    if (!ownerToken) return
    api.akshayVerify(ownerToken).then((r) => {
      if (!r.ok) setOwnerToken(null)
    })
  }, [ownerToken])

  if (!ownerToken) {
    return <LoginPage onSuccess={(tok) => setOwnerToken(tok)} />
  }

  return (
    <SessionProvider ownerToken={ownerToken}>
      <ToastProvider>
        <div className="flex h-full">
          <Sidebar view={view} onChange={setView} open={nav} onClose={() => setNav(false)} />
          <div className="flex min-w-0 flex-1 flex-col">
            <TopBar onMenu={() => setNav(true)} />
            <main className="flex-1 overflow-y-auto">
              <div className="mx-auto max-w-[1680px] px-4 py-4 lg:px-6">
                <div className="mb-4 flex items-start justify-between gap-3 border-b border-slate-200 pb-3">
                  <div>
                    <h1 className="text-[17px] font-semibold tracking-[-0.01em] text-slate-900">{title}</h1>
                    <p className="mt-0.5 max-w-3xl text-[12.5px] text-slate-500">{sub}</p>
                  </div>
                  <button
                    onClick={() => setOwnerToken(null)}
                    className="btn-ghost shrink-0 !py-1 !text-[11.5px]"
                    title="Sign out of akshay session"
                  >
                    <LogOut className="h-3.5 w-3.5" /> Sign out (akshay)
                  </button>
                </div>
                <div key={view} className="animate-fade-up">
                  {view === 'query' && <QueryView />}
                  {view === 'hack' && <HackView />}
                  {view === 'catalog' && <CatalogView />}
                  {view === 'agents' && <AgentsView />}
                  {view === 'proof' && <ComplianceView />}
                </div>
              </div>
            </main>
          </div>
        </div>
      </ToastProvider>
    </SessionProvider>
  )
}
