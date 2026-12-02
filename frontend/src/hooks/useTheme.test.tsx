import { act, render, renderHook, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { LEGACY_THEME_KEY, THEME_KEY, readChoice, resetThemeForTests, useTheme } from './useTheme'

type Listener = () => void
function mockMatchMedia(initialDark: boolean) {
  let dark = initialDark
  const listeners = new Set<Listener>()
  const mq = {
    get matches() { return dark },
    addEventListener: (_: string, l: Listener) => listeners.add(l),
    removeEventListener: (_: string, l: Listener) => listeners.delete(l),
  }
  window.matchMedia = vi.fn().mockImplementation(() => mq) as unknown as typeof window.matchMedia
  return { flip(next: boolean) { dark = next; listeners.forEach(l => l()) }, listenerCount: () => listeners.size }
}

describe('theme choice and migration', () => {
  beforeEach(() => { localStorage.clear(); document.documentElement.removeAttribute('data-theme'); resetThemeForTests(); mockMatchMedia(false) })
  afterEach(() => { localStorage.clear() })

  it('nothing stored: the default is light', () => { expect(readChoice()).toBe('light') })
  it('a stored 5.55.0 light is kept as a choice', () => {
    localStorage.setItem(LEGACY_THEME_KEY, 'light')
    expect(readChoice()).toBe('light')
  })
  it('a stored 5.55.0 dark was written automatically and counts as unset', () => {
    localStorage.setItem(LEGACY_THEME_KEY, 'dark')
    expect(readChoice()).toBe('light')
  })
  it('garbage in either key is ignored', () => {
    localStorage.setItem(THEME_KEY, '<img src=x>')
    localStorage.setItem(LEGACY_THEME_KEY, '<img src=x>')
    expect(readChoice()).toBe('light')
  })
  it('Bold is a valid stored choice; an unknown name falls back to the default', () => {
    localStorage.setItem(THEME_KEY, 'bold')
    expect(readChoice()).toBe('bold')
    localStorage.setItem(THEME_KEY, 'neon')
    expect(readChoice()).toBe('light')
  })
  it('choosing Bold shows Bold; Match system stays Light or Dark only', () => {
    const { result } = renderHook(() => useTheme())
    act(() => result.current.setChoice('bold'))
    expect(result.current.resolved).toBe('bold')
    expect(document.documentElement.getAttribute('data-theme')).toBe('bold')
    expect(localStorage.getItem(THEME_KEY)).toBe('bold')
    const mm = mockMatchMedia(true)
    act(() => result.current.setChoice('system'))
    expect(result.current.resolved).toBe('dark')
    act(() => mm.flip(false))
    expect(result.current.resolved).toBe('light')
  })
  it('the new key wins over the old one', () => {
    localStorage.setItem(THEME_KEY, 'dark')
    localStorage.setItem(LEGACY_THEME_KEY, 'light')
    expect(readChoice()).toBe('dark')
  })

  it('never writes on mount, and never touches the old key', () => {
    localStorage.setItem(LEGACY_THEME_KEY, 'light')
    renderHook(() => useTheme())
    expect(localStorage.getItem(THEME_KEY)).toBeNull()
    expect(localStorage.getItem(LEGACY_THEME_KEY)).toBe('light')
    expect(document.documentElement.getAttribute('data-theme')).toBe('light')
  })

  it('setChoice writes the new key only and applies the theme', () => {
    localStorage.setItem(LEGACY_THEME_KEY, 'light')
    const { result } = renderHook(() => useTheme())
    act(() => result.current.setChoice('dark'))
    expect(localStorage.getItem(THEME_KEY)).toBe('dark')
    expect(localStorage.getItem(LEGACY_THEME_KEY)).toBe('light')   // rollback-safe
    expect(result.current.resolved).toBe('dark')
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark')
  })

  it('"system" follows the operating system, including a change while open', () => {
    const mm = mockMatchMedia(true)
    localStorage.setItem(THEME_KEY, 'system')
    const { result } = renderHook(() => useTheme())
    expect(result.current.choice).toBe('system')
    expect(result.current.resolved).toBe('dark')
    act(() => mm.flip(false))
    expect(result.current.resolved).toBe('light')
    expect(document.documentElement.getAttribute('data-theme')).toBe('light')
  })

  it('stops listening to the system when the choice is no longer "system"', () => {
    const mm = mockMatchMedia(false)
    localStorage.setItem(THEME_KEY, 'system')
    const { result } = renderHook(() => useTheme())
    expect(mm.listenerCount()).toBe(1)
    act(() => result.current.setChoice('light'))
    expect(mm.listenerCount()).toBe(0)
  })

  it('two components using the hook stay in step', () => {
    function A() { const t = useTheme(); return <button onClick={() => t.setChoice('dark')}>set dark</button> }
    function B() { const t = useTheme(); return <p>now {t.choice}</p> }
    render(<><A /><B /></>)
    expect(screen.getByText('now light')).toBeTruthy()
    act(() => screen.getByRole('button', { name: 'set dark' }).click())
    expect(screen.getByText('now dark')).toBeTruthy()
  })
})
