import type { Role } from './types'

/**
 * Usernames offered in the login switcher. These are identities only (roles are
 * always taken from the live POST /auth/login response), and any other user from
 * users.csv can be typed via "Other user…".
 */
export const DEMO_USERS = ['support_ravi', 'analyst_kavya', 'admin_anita'] as const

/** One identity per role for side-by-side comparison and the red-team sandbox. */
export const ROLE_USERS: Record<Role, string> = {
  Admin: 'admin_anita',
  Support: 'support_ravi',
  Analyst: 'analyst_kavya',
}

export const ROLES: Role[] = ['Admin', 'Support', 'Analyst']
export const TAGS = ['PII_HIGH', 'PII_MEDIUM', 'FINANCIAL_CONFIDENTIAL', 'FREE_TEXT', 'NONE'] as const
