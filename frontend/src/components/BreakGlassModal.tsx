import { useEffect, useState } from 'react'
import { KeyRound, X } from 'lucide-react'
import { useSession } from '../context/Session'
import { ErrorPanel, Spinner } from './ui'
import { useToast } from './Toast'

export function BreakGlassModal({ onClose }: { onClose: () => void }) {
  const s = useSession()
  const toast = useToast()
  const [ticket, setTicket] = useState('')
  const [reason, setReason] = useState('')
  const [ttl, setTtl] = useState(15)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [onClose])

  const ttlOk = Number.isInteger(ttl) && ttl >= 1 && ttl <= 60
  const valid = ticket.trim() !== '' && reason.trim() !== '' && ttlOk

  async function submit() {
    if (!valid) return
    setBusy(true)
    setErr(null)
    const r = await s.grantBreakGlass({ ticket_id: ticket.trim(), reason: reason.trim(), ttl_minutes: ttl })
    setBusy(false)
    if (r.ok) { toast('warn', 'Break-glass granted', `Admin elevation for ${s.username} · ticket ${ticket.trim()} · ${ttl} min`); onClose() }
    else { setErr(r.error); toast('error', 'Break-glass rejected', r.error) }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-navy-950/65 p-4" onMouseDown={onClose}>
      <div className="card w-full max-w-md animate-fade-up overflow-hidden shadow-pop" onMouseDown={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
        <div className="flex items-center justify-between border-b border-amber-300 border-t-[3px] border-t-amber-500 bg-amber-50 px-5 py-3">
          <div className="flex items-center gap-2 text-amber-900">
            <KeyRound className="h-4 w-4 text-amber-600" />
            <h2 className="text-[14px] font-semibold">Break-Glass Temporary Admin</h2>
          </div>
          <button onClick={onClose} className="rounded p-1 text-amber-700 hover:bg-amber-100"><X className="h-4 w-4" /></button>
        </div>
        <div className="space-y-3.5 px-5 py-4">
          <p className="text-[12.5px] text-slate-600">
            Time-bound Admin elevation for <b className="font-mono">{s.username}</b>. The grant is written to the gateway and
            logged in the tamper-evident audit chain.
          </p>
          <div>
            <label className="label">Ticket ID</label>
            <input className="input mt-1 font-mono" placeholder="INC-20481" value={ticket} onChange={(e) => setTicket(e.target.value)} autoFocus />
          </div>
          <div>
            <label className="label">Reason</label>
            <textarea className="input mt-1 min-h-[72px]" placeholder="Why is unmasked access required?" value={reason} onChange={(e) => setReason(e.target.value)} />
          </div>
          <div>
            <div className="flex items-center justify-between">
              <label className="label">Duration (ttl_minutes)</label>
              <span className="font-mono text-[12px] font-semibold text-slate-800 tnum">{ttl} min</span>
            </div>
            <input type="range" min={1} max={60} value={ttl} onChange={(e) => setTtl(Number(e.target.value))} className="mt-1 w-full accent-saffron-600" />
            <div className="flex justify-between text-[10px] text-slate-400 tnum"><span>1</span><span>60</span></div>
          </div>
          {err && <ErrorPanel title="Break-glass rejected">{err}</ErrorPanel>}
        </div>
        <div className="flex justify-end gap-2 border-t border-slate-200 bg-slate-50 px-5 py-3">
          <button className="btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn !bg-amber-600 !text-white hover:!bg-amber-700" disabled={!valid || busy} onClick={submit}>
            {busy ? <Spinner className="h-3.5 w-3.5" /> : <KeyRound className="h-3.5 w-3.5" />} Grant elevation
          </button>
        </div>
      </div>
    </div>
  )
}
