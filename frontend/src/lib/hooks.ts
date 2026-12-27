import { useCallback, useEffect, useRef, useState } from 'react'
import { errorMessage } from './api'

export interface AsyncState<T> {
  data: T | null
  error: string | null
  loading: boolean
  reload: () => void
}

/** Loads data with loading / error / reload. `intervalMs` re-polls silently. */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[], intervalMs?: number): AsyncState<T> {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [tick, setTick] = useState(0)
  const fnRef = useRef(fn)
  useEffect(() => {
    fnRef.current = fn
  })

  useEffect(() => {
    let active = true
    const run = (silent: boolean) => {
      if (!silent) setLoading(true)
      fnRef
        .current()
        .then((d) => {
          if (!active) return
          setData(d)
          setError(null)
        })
        .catch((e: unknown) => {
          if (active) setError(errorMessage(e))
        })
        .finally(() => {
          if (active) setLoading(false)
        })
    }
    run(false)
    const t = intervalMs ? setInterval(() => run(true), intervalMs) : undefined
    return () => {
      active = false
      if (t) clearInterval(t)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick, intervalMs])

  const reload = useCallback(() => setTick((t) => t + 1), [])
  return { data, error, loading, reload }
}
