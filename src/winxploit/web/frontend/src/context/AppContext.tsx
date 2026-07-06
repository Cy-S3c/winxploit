import { createContext, useContext, useReducer, useEffect, useCallback, type ReactNode } from 'react'
import api, { type FrameworkStatus, type SessionData } from '../api/client'
import wsClient, { type WSEvent } from '../api/websocket'

interface AppState {
  connected: boolean
  sessions: SessionData[]
  sessionCount: number
  hostCount: number
  credentialCount: number
  moduleCount: number
  opsecLevel: string
  workspace: string
  version: string
  events: WSEvent[]
  sidebarCollapsed: boolean
  terminalExpanded: boolean
}

type Action =
  | { type: 'SET_CONNECTED'; payload: boolean }
  | { type: 'SET_STATUS'; payload: FrameworkStatus }
  | { type: 'SET_SESSIONS'; payload: SessionData[] }
  | { type: 'SET_WORKSPACE'; payload: string }
  | { type: 'ADD_EVENT'; payload: WSEvent }
  | { type: 'CLEAR_EVENTS' }
  | { type: 'TOGGLE_SIDEBAR' }
  | { type: 'TOGGLE_TERMINAL' }
  | { type: 'SET_TERMINAL'; payload: boolean }

const initialState: AppState = {
  connected: false,
  sessions: [],
  sessionCount: 0,
  hostCount: 0,
  credentialCount: 0,
  moduleCount: 0,
  opsecLevel: 'UNKNOWN',
  workspace: 'default',
  version: '1.1.0',
  events: [],
  sidebarCollapsed: false,
  terminalExpanded: false,
}

function reducer(state: AppState, action: Action): AppState {
  switch (action.type) {
    case 'SET_CONNECTED':
      return { ...state, connected: action.payload }
    case 'SET_STATUS': {
      const s = action.payload
      // sessions can be a number or { active, total } from the API
      const sessionCount = typeof s.sessions === 'object'
        ? (s.sessions?.active ?? 0)
        : (s.sessions ?? state.sessionCount)
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const _totalSessions = typeof s.sessions === 'object'
        ? (s.sessions?.total ?? 0)
        : (s.sessions ?? state.sessionCount)
      return {
        ...state,
        sessionCount: sessionCount as number,
        hostCount: (s.hosts as number) ?? state.hostCount,
        moduleCount: (s.modules as number) ?? state.moduleCount,
        credentialCount: (s.credentials as number) ?? state.credentialCount,
        opsecLevel: s.opsec_level ?? state.opsecLevel,
        workspace: s.workspace ?? state.workspace,
        version: s.version ?? state.version,
        connected: true,
      }
    }
    case 'SET_WORKSPACE':
      return { ...state, workspace: action.payload }
    case 'SET_SESSIONS':
      return { ...state, sessions: action.payload, sessionCount: action.payload.length }
    case 'ADD_EVENT': {
      const events = [...state.events, action.payload]
      if (events.length > 100) events.shift()
      return { ...state, events }
    }
    case 'CLEAR_EVENTS':
      return { ...state, events: [] }
    case 'TOGGLE_SIDEBAR':
      return { ...state, sidebarCollapsed: !state.sidebarCollapsed }
    case 'TOGGLE_TERMINAL':
      return { ...state, terminalExpanded: !state.terminalExpanded }
    case 'SET_TERMINAL':
      return { ...state, terminalExpanded: action.payload }
    default:
      return state
  }
}

interface AppContextValue {
  state: AppState
  dispatch: React.Dispatch<Action>
  refreshStatus: () => Promise<void>
  refreshSessions: () => Promise<void>
  notify: (type: 'success' | 'error' | 'warning' | 'info', title: string, message?: string) => void
}

const AppContext = createContext<AppContextValue | null>(null)

// Toast notification state managed outside React for simplicity
let toastCallback: ((type: string, title: string, message?: string) => void) | null = null
export function setToastCallback(cb: typeof toastCallback) { toastCallback = cb }

export function AppProvider({ children }: { children: ReactNode }) {
  const [state, dispatch] = useReducer(reducer, initialState)

  const notify = useCallback((type: string, title: string, message?: string) => {
    if (toastCallback) toastCallback(type, title, message)
  }, [])

  const refreshStatus = useCallback(async () => {
    try {
      const status = await api.getStatus()
      dispatch({ type: 'SET_STATUS', payload: status })
    } catch {
      // swallow
    }
  }, [])

  const refreshSessions = useCallback(async () => {
    try {
      const data = await api.getSessions()
      const sessions = Array.isArray(data) ? data : []
      dispatch({ type: 'SET_SESSIONS', payload: sessions })
    } catch {
      // swallow
    }
  }, [])

  // WebSocket setup
  useEffect(() => {
    const unsubs: (() => void)[] = []

    unsubs.push(wsClient.on('_connected', () => {
      dispatch({ type: 'SET_CONNECTED', payload: true })
    }))
    unsubs.push(wsClient.on('_disconnected', () => {
      dispatch({ type: 'SET_CONNECTED', payload: false })
    }))
    unsubs.push(wsClient.on('*', (data) => {
      dispatch({ type: 'ADD_EVENT', payload: data })
    }))
    unsubs.push(wsClient.on('session_opened', () => { refreshSessions() }))
    unsubs.push(wsClient.on('session_closed', () => { refreshSessions() }))

    wsClient.connect()

    return () => {
      unsubs.forEach(fn => fn())
      wsClient.disconnect()
    }
  }, [refreshSessions])

  // Initial data load + polling
  useEffect(() => {
    refreshStatus()
    refreshSessions()
    const interval = setInterval(() => { refreshStatus() }, 30000)
    return () => clearInterval(interval)
  }, [refreshStatus, refreshSessions])

  return (
    <AppContext.Provider value={{ state, dispatch, refreshStatus, refreshSessions, notify }}>
      {children}
    </AppContext.Provider>
  )
}

export function useApp() {
  const ctx = useContext(AppContext)
  if (!ctx) throw new Error('useApp must be used within AppProvider')
  return ctx
}
