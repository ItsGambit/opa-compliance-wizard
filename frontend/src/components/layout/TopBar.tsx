import { Menu, Moon, Search, Sun } from 'lucide-react'
import { useTheme } from '../../hooks/useTheme'
import { BRAND_NAME } from '../../utils/brand'
import { BrandMark } from '../Brand'
import { UserMenu } from '../UserMenu'
import { openCommandMenu } from '../../utils/commandMenuEvents'
import { EnvironmentPicker } from './EnvironmentPicker'
import { RegionBoundary } from '../ErrorBoundaries'
import { NotificationsBell } from './NotificationsBell'

/** The bar across the top: menu button (under 760 px, opens the drawer), brand, the environment picker, the theme button and the account
 * menu. 56 px high (52 under 760 px). The search field (an icon button under 760 px) opens the command menu; the notifications bell (5.57.0)
 * shows for administrators only. */
export function TopBar({ onMenu, onManageEnvironments }: { onMenu: () => void; onManageEnvironments: () => void }) {
  const { resolved, setChoice } = useTheme()
  const toDark = resolved === 'light'
  return (
    <header className="topbar flex h-[52px] shrink-0 items-center gap-3 max-[420px]:gap-1.5 overflow-x-clip border-b border-border bg-bg-card px-3 min-[760px]:h-14 min-[760px]:px-4">
      <button type="button" onClick={onMenu} aria-label="Toggle menu" title="Toggle menu"
        className="flex h-9 w-9 items-center justify-center rounded-md text-text-dim hover:bg-bg-hover min-[760px]:hidden">
        <Menu size={18} aria-hidden="true" />
      </button>
      <div className="flex min-w-0 items-center gap-2 max-[400px]:hidden">
        <BrandMark size={22} />
        <span className="hidden whitespace-nowrap text-sm font-semibold text-text min-[760px]:inline">{BRAND_NAME}</span>
      </div>
      <div className="min-w-0 shrink [&>*]:min-w-0 [&>*]:max-w-full"><RegionBoundary region="environment picker"><EnvironmentPicker onManage={onManageEnvironments} /></RegionBoundary></div>
      {/* 5.57.0: the command menu. A search field from 760 px up, an icon button under it; both open the same menu as Ctrl+K / Cmd+K. */}
      <button type="button" onClick={openCommandMenu} aria-haspopup="dialog" aria-keyshortcuts="Control+K Meta+K"
        className="ml-1 hidden h-9 min-w-0 max-w-[360px] flex-1 items-center gap-2 rounded-md border border-border-input bg-bg-subtle px-3 text-left text-sm text-text-dim hover:bg-bg-hover min-[760px]:flex">
        <Search size={15} aria-hidden="true" className="shrink-0" />
        <span className="min-w-0 flex-1 truncate">Search pages, reports and actions</span>
        <kbd className="shrink-0 rounded border border-border-input px-1.5 text-xs">{/Mac|iPhone|iPad/.test(navigator.platform) ? '⌘K' : 'Ctrl K'}</kbd>
      </button>
      <div className="flex-1" />
      <button type="button" onClick={openCommandMenu} aria-haspopup="dialog" aria-label="Search" title="Search"
        className="flex h-9 w-9 items-center justify-center rounded-md text-text-dim hover:bg-bg-hover min-[760px]:hidden">
        <Search size={18} aria-hidden="true" />
      </button>
      <RegionBoundary region="notifications bell"><NotificationsBell /></RegionBoundary>
      <button type="button" onClick={() => setChoice(toDark ? 'dark' : 'light')} aria-label={toDark ? 'Switch to dark theme' : 'Switch to light theme'}
        title={toDark ? 'Switch to dark theme' : 'Switch to light theme'}
        className="flex h-9 w-9 items-center justify-center rounded-md text-text-dim hover:bg-bg-hover">
        {toDark ? <Moon size={18} aria-hidden="true" /> : <Sun size={18} aria-hidden="true" />}
      </button>
      <RegionBoundary region="account menu"><UserMenu /></RegionBoundary>
    </header>
  )
}
