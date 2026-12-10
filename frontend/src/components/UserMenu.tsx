import { clearAccessMapPrefs } from '../utils/accessMapPrefs'
import { User } from 'lucide-react'
import { useWhoami } from '../api/hooks'
import { useTheme, type ThemeChoice } from '../hooks/useTheme'
import { ActionMenu, type ActionMenuItem } from './ActionMenu'

function initials(email: string | null | undefined): string {
  const local = (email ?? '').split('@')[0].split(/[._-]+/).filter(Boolean)
  const letters = local.length >= 2 ? local[0][0] + local[1][0] : (local[0] ?? '').slice(0, 2)
  return (letters || '?').toUpperCase()
}

const CHOICES: { value: ThemeChoice; label: string }[] = [
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
  { value: 'bold', label: 'Bold' },
  { value: 'system', label: 'Match system' },
]

/** The account menu in the top bar: who is signed in (hosted mode), the theme choice, and Log out. In local mode there is no login, so the
 * menu holds only the theme. Behind the Okta login gate (nginx auth_request -> server/auth_gate.py) /api/whoami reports is_local = false. */
export function UserMenu() {
  const { data: whoami } = useWhoami()
  const { choice, setChoice } = useTheme()
  const hosted = !!whoami && !whoami.is_local

  const items: ActionMenuItem[] = CHOICES.map(c => ({
    key: `theme-${c.value}`, label: `Theme: ${c.label}`, kind: 'radio' as const, checked: choice === c.value, onSelect: () => setChoice(c.value),
  }))
  if (hosted) items.push({ key: 'logout', label: 'Log out', href: '/logout', separated: true, onSelect: () => { clearAccessMapPrefs() } })

  return (
    <ActionMenu
      label="Account menu"
      menuLabel="Account"
      buttonLabel="Account menu"
      hideChevron
      buttonClassName="inline-flex h-9 w-9 items-center justify-center rounded-full border border-border-input bg-bg-card text-xs font-semibold text-text-dim hover:bg-bg-hover"
      buttonContent={<span aria-hidden="true">{hosted ? initials(whoami?.email) : <User size={16} />}</span>}
      menuHeader={hosted ? <span title="Signed in via Okta">{whoami?.email}</span> : <span>Local mode: no sign-in</span>}
      items={items}
    />
  )
}
