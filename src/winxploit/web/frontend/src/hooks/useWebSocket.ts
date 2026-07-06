import { useEffect, useRef } from 'react'
import wsClient, { type WSEvent } from '@/api/websocket'

/**
 * Subscribe to a specific WebSocket event type with automatic cleanup.
 *
 * The handler is wrapped in a stable ref so the subscription is never
 * torn down and re-created when the consumer passes an inline function.
 */
export default function useWebSocket(
  eventType: string,
  handler: (data: WSEvent) => void,
): void {
  const handlerRef = useRef(handler)
  handlerRef.current = handler

  useEffect(() => {
    const listener = (data: WSEvent) => {
      handlerRef.current(data)
    }

    const unsubscribe = wsClient.on(eventType, listener)

    return () => {
      unsubscribe()
    }
  }, [eventType])
}
