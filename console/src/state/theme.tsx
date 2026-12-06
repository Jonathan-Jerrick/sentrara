import { useCallback, useEffect, useState } from 'react'

export type Theme = 'dark' | 'light'

function stored(): Theme | null {
  try {
    const value = localStorage.getItem('cp.theme')
    return value === 'dark' || value === 'light' ? value : null
  } catch {
    return null
  }
}

function fromSystem(): Theme {
  return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
}

export function useTheme() {
  const [theme, setTheme] = useState<Theme>(() => stored() ?? fromSystem())

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    try {
      localStorage.setItem('cp.theme', theme)
    } catch {
      /* the choice lasts for this tab */
    }
  }, [theme])

  // Follow the OS only while the reader has not picked a side themselves.
  useEffect(() => {
    if (stored()) return
    const query = window.matchMedia('(prefers-color-scheme: light)')
    const sync = (event: MediaQueryListEvent) => setTheme(event.matches ? 'light' : 'dark')
    query.addEventListener('change', sync)
    return () => query.removeEventListener('change', sync)
  }, [])

  return { theme, toggle: useCallback(() => setTheme((t) => (t === 'dark' ? 'light' : 'dark')), []) }
}
