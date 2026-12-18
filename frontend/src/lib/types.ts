export type Role = 'Admin' | 'Support' | 'Analyst'
export type Backend = 'sqlite' | 'postgres' | 'mysql'
export type Tag = 'PII_HIGH' | 'PII_MEDIUM' | 'FINANCIAL_CONFIDENTIAL' | 'FREE_TEXT' | 'NONE'
export type Cell = string | number | boolean | null

export interface LoginResponse { access_token: string; token_type: string; role: Role }

export interface QueryResponse {
  columns: string[]
  rows: Cell[][]
  row_count: number
  latency_ms: number
  tables: string[]
  rewritten_sql: string
}

export interface CatalogColumn {
  data_type: string
  tag: Tag
  sub_type: string
  confidence: number
  reason: string
  overridden: boolean
}
export interface Catalog {
  version?: number
  dialect?: string
  scanned_at?: string
  tables: Record<string, { columns: Record<string, CatalogColumn> }>
}
export interface CatalogResponse { catalog: Catalog; unscanned_alarms: string[] }

export interface LeakReport {
  tables_checked: number
  total_sensitive_cells: number
  leaked_cells: number
  leak_free_pct: number
  tables: { table: string; sensitive_cols: number; cells_checked: number; leaked_cells: number }[]
}

export interface AuditVerify {
  valid: boolean
  total_entries: number
  broken_index: number | null
  reason: string
}

export interface AuditLogEntry {
  ts?: string
  user: string
  role: string
  dialect: string
  status: string
  original_query: string
  tables: string[]
  row_count: number
  latency_ms: number
  entry_hash?: string
}

export interface AgentReport {
  agent_name: string
  status: 'ok' | 'warning' | 'alert'
  summary: string
  details: Record<string, unknown>
  ran_at?: string
}

export interface AgentsRunResponse {
  overall_status: 'ok' | 'warning' | 'alert'
  agents: AgentReport[]
}

export interface BreakGlassRecord {
  user: string
  ticket_id: string
  reason: string
  granted_at: string
  expires_at: string
}

export interface PolicyDoc {
  version?: number
  roles: Record<string, { default: string; tags: Record<string, { default: string; sub_types?: Record<string, string> }> }>
}

export type Outcome<T> = { ok: true; data: T } | { ok: false; status: number; error: string }
