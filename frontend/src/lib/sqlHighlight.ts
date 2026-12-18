/** Display-only SQL tokenizer for the editor overlay. Never touches the executed statement. */
const KEYWORDS = new Set((
  'SELECT FROM WHERE JOIN LEFT RIGHT INNER OUTER FULL CROSS ON AS AND OR NOT IN IS NULL LIKE BETWEEN GROUP BY ORDER HAVING LIMIT OFFSET ' +
  'UNION ALL DISTINCT WITH CASE WHEN THEN ELSE END ASC DESC EXISTS OVER PARTITION INSERT UPDATE DELETE DROP CREATE ALTER TABLE INTO VALUES SET'
).split(' '))
const FUNCS = new Set('COUNT SUM AVG MIN MAX SUBSTR SUBSTRING UPPER LOWER LENGTH COALESCE CAST ROUND ABS TRIM REPLACE CONCAT'.split(' '))

export type SqlTokenKind = 'kw' | 'fn' | 'str' | 'num' | 'id' | 'cm' | 'pn' | 'ws'
export interface SqlToken { kind: SqlTokenKind; text: string }

const RE = /(--[^\n]*|\/\*[\s\S]*?\*\/)|('(?:[^']|'')*'?)|("(?:[^"]|"")*"?)|(\d+(?:\.\d+)?)|([A-Za-z_][A-Za-z0-9_]*)|(\s+)|([\s\S])/g

export function tokenizeSql(src: string): SqlToken[] {
  const out: SqlToken[] = []
  for (const m of src.matchAll(RE)) {
    if (m[1]) out.push({ kind: 'cm', text: m[1] })
    else if (m[2]) out.push({ kind: 'str', text: m[2] })
    else if (m[3]) out.push({ kind: 'id', text: m[3] })
    else if (m[4]) out.push({ kind: 'num', text: m[4] })
    else if (m[5]) {
      const up = m[5].toUpperCase()
      out.push({ kind: KEYWORDS.has(up) ? 'kw' : FUNCS.has(up) && src[(m.index ?? 0) + m[5].length] === '(' ? 'fn' : 'id', text: m[5] })
    } else if (m[6]) out.push({ kind: 'ws', text: m[6] })
    else out.push({ kind: 'pn', text: m[7] })
  }
  return out
}
