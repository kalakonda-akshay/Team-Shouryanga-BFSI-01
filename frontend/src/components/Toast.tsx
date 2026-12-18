import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Info, X } from 'lucide-react'

type Kind = 'success' | 'error' | 'info' | 'warn'
interface Toast { id: number; kind: Kind; title: string; detail?: string }
type Push = (kind: Kind, title: string, detail?: string) => void

const Ctx = createContext<Push>(() => {})
export const useToast = () => useContext(Ctx)

const STYLE: Record<Kind, { bar: string; icon: ReactNode }> = {
  success: { bar: 'bg-emerald-500', icon: <CheckCircle2 className="h-4 w-4 text-emerald-600" /> },
  error: { bar: 'bg-red-600', icon: <AlertTriangle className="h-4 w-4 text-red-600" /> },
  warn: { bar: 'bg-saffron-500', icon: <AlertTriangle className="h-4 w-4 text-saffron-600" /> },
  info: { bar: 'bg-navy-700', icon: <Info className="h-4 w-4 text-navy-700" /> },
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([])
  const seq = useRef(0)
  const dismiss = useCallback((id: number) => setItems((l) => l.filter((t) => t.id !== id)), [])
  const push = useCallback<Push>((kind, title, detail) => {
    const id = ++seq.current
    setItems((l) => [...l.slice(-3), { id, kind, title, detail }])
    setTimeout(() => dismiss(id), kind === 'error' ? 7000 : 4000)
  }, [dismiss])
  const value = useMemo(() => push, [push])
  return (
    <Ctx.Provider value={value}>
      {children}
      <div aria-live="polite" className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[340px] max-w-[calc(100vw-2rem)] flex-col gap-2">
        {items.map((t) => (
          <div key={t.id} className="pointer-events-auto relative flex animate-toast-in gap-2.5 overflow-hidden rounded border border-slate-200 bg-white py-2.5 pl-4 pr-2 shadow-pop">
            <span className={`absolute inset-y-0 left-0 w-[3px] ${STYLE[t.kind].bar}`} />
            <span className="mt-px">{STYLE[t.kind].icon}</span>
            <div className="min-w-0 flex-1">
              <div className="text-[12.5px] font-semibold text-slate-900">{t.title}</div>
              {t.detail && <div className="mt-0.5 break-words text-[11.5px] text-slate-500">{t.detail}</div>}
            </div>
            <button onClick={() => dismiss(t.id)} aria-label="Dismiss" className="h-5 w-5 rounded text-slate-400 hover:bg-slate-100 hover:text-slate-700"><X className="mx-auto h-3.5 w-3.5" /></button>
          </div>
        ))}
      </div>
    </Ctx.Provider>
  )
}
