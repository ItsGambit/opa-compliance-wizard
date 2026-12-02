import { Menu, Moon, Sun } from 'lucide-react'
import { useTheme } from '../../hooks/useTheme'
import { BRAND_NAME } from '../../utils/brand'
import { BrandMark } from '../Brand'
import { UserMenu } from '../UserMenu'
import { EnvironmentPicker } from './EnvironmentPicker'
import { NotificationsBell } from './NotificationsBell'

/** The bar across the top: menu button (under 760 px, opens the drawer), brand, the environment picker, the theme button and the account
 * menu. 56 px high (52 under 760 px). The notifications bell (5.57.0) shows for administrators only; search is a later proposal. */
export function TopBar({ onMenu, onManageEnvironments }: { onMenu: () => void; onManageEnvironments: () => void }) {
  const { resolved, setChoice } = useTheme()
  const toDark = resolved === 'light'
  return (
    <header className="flex h-[52px] shrink-0 items-center gap-3 border-b border-border bg-bg-card px-3 min-[760px]:h-14 min-[760px]:px-4">
      <button type="button" onClick={onMenu} aria-label="Toggle menu" title="Toggle menu"
        className="flex h-9 w-9 items-center justify-center rounded-md text-text-dim hover:bg-bg-hover min-[760px]:hidden">
        <Menu size={18} aria-hidden="true" />
      </button>
      <div className="flex min-w-0 items-center gap-2">
        <BrandMark size={22} />
        <span className="hidden whitespace-nowrap text-sm font-semibold text-text min-[760px]:inline">{BRAND_NAME}</span>
      </div>
      <EnvironmentPicker onManage={onManageEnvironments} />
      <div className="flex-1" />
      <NotificationsBell />
      <button type="button" onClick={() => setChoice(toDark ? 'dark' : 'light')} aria-label={toDark ? 'Switch to dark theme' : 'Switch to light theme'}
        title={toDark ? 'Switch to dark theme' : 'Switch to light theme'}
        className="flex h-9 w-9 items-center justify-center rounded-md text-text-dim hover:bg-bg-hover">
        {toDark ? <Moon size={18} aria-hidden="true" /> : <Sun size={18} aria-hidden="true" />}
      </button>
      <UserMenu />
    </header>
  )
}
