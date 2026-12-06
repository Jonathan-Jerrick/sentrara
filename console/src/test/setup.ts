import '@testing-library/jest-dom/vitest'

import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'

import { clearCache } from '../state/store'

// Testing Library unmounts on its own only when the runner exposes globals.
// The resource cache lives in the module, so it is emptied between tests too.
afterEach(() => {
  cleanup()
  clearCache()
})

// jsdom has no matchMedia, and the theme toggle on every page asks it.
if (typeof window !== 'undefined' && !window.matchMedia) {
  window.matchMedia = (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    }) as MediaQueryList
}
