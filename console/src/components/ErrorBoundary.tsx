/** Catches a render crash so one bad component does not blank the page.
 *
 * React offers no hook form of this, which is the only reason it is a class.
 * Without it, an exception thrown during render unmounts the whole tree and the
 * user is left looking at white, with the real error visible only in a console
 * they will never open.
 */

import { Component, type ErrorInfo, type ReactNode } from 'react'

type Props = { children: ReactNode }
type State = { error: Error | null }

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('render failed', error, info.componentStack)
  }

  render() {
    const { error } = this.state
    if (!error) return this.props.children

    return (
      <div className="flex min-h-screen items-center justify-center p-6">
        <div className="panel w-full max-w-md p-6">
          <h1 className="text-base font-semibold text-ink">This page stopped working</h1>
          <p className="mt-2 text-sm text-ink-2">
            Reloading usually clears it. Your recorded calls are unaffected.
          </p>
          <pre className="scroll-x mt-4 rounded-lg bg-canvas p-3 text-xs text-ink-2">
            {error.message}
          </pre>
          <button className="btn btn-primary mt-4" onClick={() => window.location.reload()}>
            Reload
          </button>
        </div>
      </div>
    )
  }
}
