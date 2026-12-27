import type { ReactNode } from 'react'
import type { AsyncState } from '../lib/hooks'
import { ErrorState } from './ErrorState'
import { SkeletonBlock } from './Skeleton'

/** Renders skeleton while loading the first time, error + retry on failure, else children(data). */
export function Async<T>({ state, children, lines = 3 }: { state: AsyncState<T>; children: (data: T) => ReactNode; lines?: number }) {
  if (state.data === null && state.loading) return <SkeletonBlock lines={lines} />
  if (state.error && state.data === null) return <ErrorState message={state.error} onRetry={state.reload} />
  if (state.data === null) return <SkeletonBlock lines={lines} />
  return (
    <>
      {state.error && (
        <div className="alert warn" role="alert" data-testid="refresh-error">
          Could not refresh: {state.error}{' '}
          <button type="button" className="btn small" onClick={state.reload}>
            Retry
          </button>
        </div>
      )}
      {children(state.data)}
    </>
  )
}
