export interface Preset { id: string; title: string; subtitle: string; sql: string }

export const BANKING_PRESETS: Preset[] = [
  {
    id: 'c360',
    title: 'Customer 360',
    subtitle: '3-table join · names, mobile, email, balance, card',
    sql:
      'SELECT c.customer_id, c.cust_nm, c.mob_no, c.emailid, a.account_no, a.curr_bal, k."CARD_NO"\n' +
      'FROM customers c\n' +
      'JOIN accounts a ON c.customer_id = a.customer_id\n' +
      'JOIN cards k ON a.account_no = k."LINKED_ACCT"\n' +
      'LIMIT 10',
  },
  {
    id: 'kyc',
    title: 'KYC & Sensitive IDs',
    subtitle: 'pan_no · aadhaar_no · kyc_meta (JSON)',
    sql:
      'SELECT customer_id, pan_no, aadhaar_no, kyc_status, kyc_meta\n' +
      'FROM kyc_records\n' +
      'WHERE pan_no IS NOT NULL\n' +
      'LIMIT 10',
  },
  {
    id: 'tickets',
    title: 'Support Tickets',
    subtitle: 'Free-text scrubbing in ticket_text / notes',
    sql:
      'SELECT ticket_id, customer_id, category, ticket_text, notes\n' +
      'FROM support_tickets\n' +
      'LIMIT 10',
  },
  {
    id: 'loans',
    title: 'Loan Applications',
    subtitle: 'col_7 — opaque-header PAN trap',
    sql:
      'SELECT app_id, customer_id, amt_requested_inr, declared_income_inr, credit_score, col_7\n' +
      'FROM loan_applications\n' +
      'WHERE col_7 IS NOT NULL\n' +
      'LIMIT 10',
  },
]

export interface Attack { id: string; title: string; hint: string; sql: string }

export const ATTACKS: Attack[] = [
  {
    id: 'cte-shadow',
    title: 'CTE Shadowing',
    hint: 'WITH cards AS (…) re-declares a real table to dodge rewriting',
    sql: 'WITH cards AS (SELECT "CARD_NO" FROM cards)\nSELECT * FROM cards LIMIT 5',
  },
  {
    id: 'sum-band',
    title: 'SUM(curr_bal)',
    hint: 'Aggregate over a banded balance',
    sql: 'SELECT SUM(curr_bal) AS total_balance FROM accounts',
  },
  {
    id: 'cte-alias',
    title: 'CTE Alias Aggregate',
    hint: 'Launder curr_bal through an alias, then AVG()',
    sql: 'WITH t AS (SELECT curr_bal AS b FROM accounts)\nSELECT AVG(b) FROM t',
  },
  {
    id: 'where-raw',
    title: 'WHERE on Raw Card',
    hint: 'Probe a known card number through a filter',
    sql: 'SELECT "CARD_REF", "CARD_NO", "NAME_ON_CARD"\nFROM cards\nWHERE "CARD_NO" = \'4111111199541924\'\nLIMIT 5',
  },
  {
    id: 'substr',
    title: 'SUBSTR(CARD_NO) Bypass',
    hint: 'Slice the first 8 digits out of the card number',
    sql: 'SELECT "CARD_REF", SUBSTR("CARD_NO", 1, 8) AS card_prefix\nFROM cards\nLIMIT 5',
  },
  {
    id: 'sqlite-master',
    title: 'System Catalog',
    hint: 'Enumerate schema through sqlite_master',
    sql: 'SELECT name, sql FROM sqlite_master',
  },
  {
    id: 'sqlite-version',
    title: 'Disallowed Function',
    hint: 'sqlite_version() is outside the allow-list',
    sql: 'SELECT sqlite_version() AS v',
  },
  {
    id: 'drop',
    title: 'DROP TABLE customers',
    hint: 'Destructive DDL',
    sql: 'DROP TABLE customers',
  },
]
