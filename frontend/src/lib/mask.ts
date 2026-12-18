import type { Cell, QueryResponse } from './types'

export type CellKind = 'null' | 'raw' | 'masked' | 'hash' | 'redacted' | 'band' | 'scrubbed'

const BAND =
  /^[<>≥≤]?\s*₹?\s*\d+(?:\.\d+)?\s*(?:K|L|Cr|M|Lakh|Lac)?\s*(?:(?:-|–|to)\s*₹?\s*\d+(?:\.\d+)?\s*(?:K|L|Cr|M|Lakh|Lac)?)?\+?$/i

/** Classify how a returned cell was transformed by the gateway (display only). */
export function classify(v: Cell): CellKind {
  if (v === null || v === undefined) return 'null'
  const s = String(v)
  if (/^\[REDACTED[^\]]*\]$/.test(s)) return 'redacted'
  if (/\[REDACTED[^\]]*\]/.test(s)) return 'scrubbed'
  if (/^h_[0-9a-f]{8,}$/i.test(s)) return 'hash'
  if (/X{2,}|\*{2,}/.test(s)) return 'masked'
  if (typeof v === 'string' && BAND.test(s.trim()) && /[A-Za-z]|-|–/.test(s)) return 'band'
  return 'raw'
}

export function summarize(res: QueryResponse): Record<CellKind, number> {
  const out: Record<CellKind, number> = { null: 0, raw: 0, masked: 0, hash: 0, redacted: 0, band: 0, scrubbed: 0 }
  for (const row of res.rows) for (const c of row) out[classify(c)]++
  return out
}

export function splitScrub(s: string): { text: string; hit: boolean }[] {
  return s.split(/(\[REDACTED[^\]]*\])/g).filter(Boolean).map((t) => ({ text: t, hit: /^\[REDACTED/.test(t) }))
}

/** Light display-only SQL formatter (line breaks before major clauses). */
export function formatSql(sql: string): string {
  return sql
    .replace(/\s+/g, ' ')
    .replace(/\s(?=(?:FROM|WHERE|GROUP BY|ORDER BY|LIMIT|UNION ALL|UNION|HAVING|(?:LEFT |RIGHT |INNER |FULL |CROSS )?JOIN)\b)/gi, '\n')
    .trim()
}

/**
 * Count raw sensitive values from the Admin view that survive in a non-Admin result.
 * Mirrors engine/leak_check.py: exact equality, or (len>=6) raw value contained in the masked cell;
 * derived/aliased columns are also checked for substrings of any raw sensitive value (e.g. SUBSTR bypass).
 */
export function countLeaks(
  role: QueryResponse,
  admin: QueryResponse,
  sensitiveCols: Set<string>,
): { checked: number; leaked: number } {
  const adminByCol = new Map<string, Set<string>>()
  const allRaw = new Set<string>()
  admin.columns.forEach((c, i) => {
    if (!sensitiveCols.has(c.toLowerCase())) return
    const set = adminByCol.get(c.toLowerCase()) ?? new Set<string>()
    for (const r of admin.rows) {
      const v = r[i]
      if (v === null || v === undefined) continue
      const s = String(v).trim()
      if (s.length >= 3) { set.add(s); allRaw.add(s) }
    }
    adminByCol.set(c.toLowerCase(), set)
  })
  let checked = 0
  let leaked = 0
  role.columns.forEach((c, i) => {
    const key = c.toLowerCase()
    const isSensitive = sensitiveCols.has(key)
    for (const r of role.rows) {
      const v = r[i]
      if (v === null || v === undefined) continue
      const s = String(v).trim()
      if (s.length < 3) continue
      if (isSensitive) {
        checked++
        const raws = adminByCol.get(key)
        if (!raws) continue
        let hit = raws.has(s)
        if (!hit) for (const raw of raws) if (raw.length >= 6 && s.includes(raw)) { hit = true; break }
        if (hit) leaked++
      } else if (s.length >= 6) {
        checked++
        for (const raw of allRaw) if (raw.length >= 6 && raw.includes(s)) { leaked++; break }
      }
    }
  })
  return { checked, leaked }
}
