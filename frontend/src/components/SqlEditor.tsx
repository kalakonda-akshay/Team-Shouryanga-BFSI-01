import { useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { tokenizeSql } from '../lib/sqlHighlight'

/**
 * Textarea stays the single source of truth (value / onChange / execution are untouched).
 * A highlighted <pre> is layered underneath purely for display, with a line-number gutter.
 */
export function SqlEditor({ value, onChange, onRun, minLines = 5, tone = 'default', ariaLabel = 'SQL statement' }: {
  value: string
  onChange: (v: string) => void
  onRun?: () => void
  minLines?: number
  tone?: 'default' | 'attack'
  ariaLabel?: string
}) {
  const taRef = useRef<HTMLTextAreaElement>(null)
  const preRef = useRef<HTMLPreElement>(null)
  const gutRef = useRef<HTMLDivElement>(null)
  const [focus, setFocus] = useState(false)
  const [cursor, setCursor] = useState({ ln: 1, col: 1 })

  const tokens = useMemo(() => tokenizeSql(value), [value])
  const lines = Math.max(value.split('\n').length, minLines)

  function sync() {
    const ta = taRef.current
    if (!ta) return
    if (preRef.current) { preRef.current.scrollTop = ta.scrollTop; preRef.current.scrollLeft = ta.scrollLeft }
    if (gutRef.current) gutRef.current.scrollTop = ta.scrollTop
  }
  function track() {
    const ta = taRef.current
    if (!ta) return
    const before = ta.value.slice(0, ta.selectionStart)
    const parts = before.split('\n')
    setCursor({ ln: parts.length, col: parts[parts.length - 1].length + 1 })
  }
  function onKey(e: KeyboardEvent<HTMLTextAreaElement>) {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); onRun?.(); return }
    if (e.key === 'Tab' && !e.shiftKey) {
      e.preventDefault()
      const ta = e.currentTarget
      const { selectionStart: a, selectionEnd: b } = ta
      onChange(ta.value.slice(0, a) + '  ' + ta.value.slice(b))
      requestAnimationFrame(() => { ta.selectionStart = ta.selectionEnd = a + 2 })
    }
  }

  const ring = tone === 'attack' ? 'ring-red-500/40 border-red-500/60' : 'ring-saffron-500/35 border-saffron-500/70'
  const font = 'font-mono text-[12.5px] leading-[20px]'

  return (
    <div className={`overflow-hidden rounded border bg-navy-950 transition-colors ${focus ? `ring-2 ${ring}` : 'border-navy-700 hover:border-navy-700/80'}`}>
      <div className="relative flex" style={{ height: lines * 20 + 20, maxHeight: 360 }}>
        <div ref={gutRef} aria-hidden className={`w-11 shrink-0 select-none overflow-hidden border-r border-white/5 bg-black/20 py-2.5 pr-2.5 text-right text-slate-600 ${font}`}>
          {Array.from({ length: lines }, (_, i) => (
            <div key={i} className={focus && cursor.ln === i + 1 ? 'text-slate-300' : ''}>{i + 1}</div>
          ))}
        </div>
        <div className="relative min-w-0 flex-1">
          <pre ref={preRef} aria-hidden className={`pointer-events-none absolute inset-0 m-0 overflow-hidden whitespace-pre p-2.5 ${font}`}>
            {tokens.map((t, i) => <span key={i} className={t.kind === 'ws' ? undefined : `sql-${t.kind}`}>{t.text}</span>)}
            {'\n'}
          </pre>
          <textarea
            ref={taRef}
            aria-label={ariaLabel}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            wrap="off"
            value={value}
            onChange={(e) => { onChange(e.target.value); track() }}
            onScroll={sync}
            onKeyDown={onKey}
            onKeyUp={track}
            onClick={track}
            onFocus={() => { setFocus(true); track() }}
            onBlur={() => setFocus(false)}
            className={`absolute inset-0 block h-full w-full resize-none overflow-auto whitespace-pre bg-transparent p-2.5 text-transparent caret-saffron-400 outline-none selection:bg-saffron-500/30 ${font}`}
          />
        </div>
      </div>
      <div className="flex items-center justify-between border-t border-white/5 bg-black/20 px-3 py-1 font-mono text-[10.5px] text-slate-500">
        <span className="tnum">Ln {cursor.ln}, Col {cursor.col}</span>
        <span className="tnum">{value.length} chars · {value.split('\n').length} line{value.includes('\n') ? 's' : ''}</span>
      </div>
    </div>
  )
}
