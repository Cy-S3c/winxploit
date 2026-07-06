type EventHandler = (data: WSEvent) => void

export interface WSEvent {
  type?: string
  name?: string
  [key: string]: unknown
}

class WSClient {
  private url: string
  private handlers: Record<string, EventHandler[]> = {}
  private ws: WebSocket | null = null
  private reconnectDelay = 1000
  private maxReconnectDelay = 30000
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private intentionalClose = false

  connected = false

  constructor() {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    this.url = `${proto}//${window.location.host}/ws/events`
  }

  connect() {
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return
    }
    this.intentionalClose = false

    try {
      this.ws = new WebSocket(this.url)
    } catch {
      this.scheduleReconnect()
      return
    }

    this.ws.onopen = () => {
      this.connected = true
      this.reconnectDelay = 1000
      this.dispatch('_connected', { type: '_connected' })
    }

    this.ws.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data) as WSEvent
        const type = data.type || data.name || '_unknown'
        this.dispatch(type, data)
        this.dispatch('*', data)
      } catch {
        // ignore parse errors
      }
    }

    this.ws.onclose = (ev) => {
      this.connected = false
      this.dispatch('_disconnected', { type: '_disconnected', code: ev.code, reason: ev.reason })
      if (!this.intentionalClose) {
        this.scheduleReconnect()
      }
    }

    this.ws.onerror = () => {
      this.connected = false
    }
  }

  disconnect() {
    this.intentionalClose = true
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
    if (this.ws) {
      this.ws.onclose = null
      this.ws.close()
      this.ws = null
    }
    this.connected = false
  }

  private scheduleReconnect() {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer)
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      this.connect()
    }, this.reconnectDelay)
    this.reconnectDelay = Math.min(this.reconnectDelay * 2, this.maxReconnectDelay)
  }

  private dispatch(type: string, data: WSEvent) {
    const fns = this.handlers[type]
    if (!fns || fns.length === 0) return
    for (const fn of fns) {
      try { fn(data) } catch { /* swallow handler errors */ }
    }
  }

  on(type: string, handler: EventHandler): () => void {
    if (!this.handlers[type]) this.handlers[type] = []
    this.handlers[type].push(handler)
    return () => this.off(type, handler)
  }

  off(type: string, handler: EventHandler) {
    const list = this.handlers[type]
    if (!list) return
    this.handlers[type] = list.filter(h => h !== handler)
  }

  removeAll(type?: string) {
    if (type) {
      delete this.handlers[type]
    } else {
      this.handlers = {}
    }
  }

  send(data: unknown) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(data))
    }
  }

  subscribe(patterns: string[]) {
    this.send({ action: 'subscribe', patterns })
  }

  unsubscribe(patterns: string[]) {
    this.send({ action: 'unsubscribe', patterns })
  }
}

export const wsClient = new WSClient()
export default wsClient
