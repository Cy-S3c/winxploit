import { useState, useEffect, useCallback, useRef } from 'react'
import { APIError } from '@/api/client'

interface UseApiResult<T> {
  data: T | null
  loading: boolean
  error: string | null
  refetch: () => Promise<void>
}

/**
 * Generic data-fetching hook with automatic cleanup via AbortController.
 *
 * Calls `fetcher` on mount and whenever any value in `deps` changes.
 * Returns the loading / error / data triple plus a manual `refetch` handle.
 */
export default function useApi<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  deps: unknown[] = [],
): UseApiResult<T> {
  const [data, setData] = useState<T | null>(null)
  const [loading, setLoading] = useState<boolean>(true)
  const [error, setError] = useState<string | null>(null)

  // Keep a stable ref to the latest fetcher so the effect closure never
  // goes stale when the consumer passes an inline arrow.
  const fetcherRef = useRef(fetcher)
  fetcherRef.current = fetcher

  const execute = useCallback(async (signal?: AbortSignal) => {
    setLoading(true)
    setError(null)

    try {
      const result = await fetcherRef.current(signal ?? new AbortController().signal)
      if (!signal?.aborted) {
        setData(result)
      }
    } catch (err: unknown) {
      if (signal?.aborted) return

      if (err instanceof APIError) {
        setError(err.detail)
      } else if (err instanceof DOMException && err.name === 'AbortError') {
        // Request was aborted during cleanup -- silently ignore.
        return
      } else if (err instanceof Error) {
        setError(err.message)
      } else {
        setError('An unknown error occurred')
      }
    } finally {
      if (!signal?.aborted) {
        setLoading(false)
      }
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    execute(controller.signal)
    return () => controller.abort()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)

  const refetch = useCallback(async () => {
    await execute()
  }, [execute])

  return { data, loading, error, refetch }
}
