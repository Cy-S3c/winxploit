import { useState, useMemo, useEffect, useCallback, useRef } from 'react'
import { useLocation } from 'react-router-dom'
import { useApp } from '@/context/AppContext'
import {
  Bell,
  Search,
  Monitor,
  Shield,
  ChevronRight,
  X,
  Trash2,
} from 'lucide-react'

/** Maps route paths to display names for breadcrumbs. */
const routeNames: Record<string, string> = {
  '/dashboard': 'Dashboard',
  '/console': 'Console',
  '/sessions': 'Sessions',
  '/hosts': 'Hosts',
  '/modules': 'Modules',
  '/credentials': 'Credentials',
  '/loot': 'Loot',
  '/attack-graph': 'Attack Graph',
  '/opsec': 'OPSEC',
  '/reports': 'Reports',
  '/settings': 'Settings',
}

/** Map OPSEC levels to badge styling. */
const opsecStyles: Record<string, string> = {
  STEALTH: 'badge-stealth',
  LOW: 'badge-low',
  MEDIUM: 'badge-medium',
  HIGH: 'badge-high',
  LOUD: 'badge-loud',
  UNKNOWN: 'bg-bg-surface text-text-muted',
}

export default function Topbar() {
  const { state, dispatch } = useApp()
  const location = useLocation()
  const [showNotifications, setShowNotifications] = useState(false)
  const panelRef = useRef<HTMLDivElement>(null)

  const pageName = useMemo(() => {
    return routeNames[location.pathname] ?? 'Winxploit'
  }, [location.pathname])

  const eventCount = state.events.length

  // Close panel on outside click
  useEffect(() => {
    if (!showNotifications) return
    const handler = (e: MouseEvent) => {
      if (panelRef.current && !panelRef.current.contains(e.target as Node)) {
        setShowNotifications(false)
      }
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [showNotifications])

  // Ctrl+K handler — dispatches a custom event for a command palette
  const handleCommandPalette = useCallback(() => {
    window.dispatchEvent(new CustomEvent('winxploit:command-palette'))
  }, [])

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault()
        handleCommandPalette()
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [handleCommandPalette])

  const opsecBadgeClass = opsecStyles[state.opsecLevel] ?? opsecStyles['UNKNOWN']

  return (
    <header
      className="flex items-center justify-between px-4 bg-bg-secondary border-b border-border shrink-0 select-none"
      style={{ height: '50px', minHeight: '50px' }}
    >
      {/* Left: Breadcrumb */}
      <div className="flex items-center gap-1.5 text-sm min-w-0">
        <span className="text-text-muted font-mono">Winxploit</span>
        <ChevronRight size={14} className="text-text-muted shrink-0" />
        <span className="text-text-primary font-medium truncate">{pageName}</span>
      </div>

      {/* Center: Command palette trigger */}
      <button
        onClick={handleCommandPalette}
        className="
          flex items-center gap-2 px-3 py-1.5
          bg-bg-tertiary border border-border rounded
          text-text-muted text-xs font-mono
          hover:border-border-light hover:text-text-secondary
          transition-colors duration-100
        "
        title="Open command palette (Ctrl+K)"
      >
        <Search size={14} className="shrink-0" />
        <span className="hidden sm:inline">Search commands...</span>
        <kbd className="hidden sm:inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-bg-surface text-text-muted text-[0.625rem] font-mono border border-border">
          Ctrl+K
        </kbd>
      </button>

      {/* Right: Status indicators */}
      <div className="flex items-center gap-3">
        {/* Notifications bell */}
        <div className="relative" ref={panelRef}>
          <button
            className="relative p-1.5 text-text-muted hover:text-text-primary transition-colors duration-100 cursor-pointer"
            title={`${eventCount} events`}
            aria-label={`${eventCount} notifications`}
            onClick={() => setShowNotifications((p) => !p)}
          >
            <Bell size={18} />
            {eventCount > 0 && (
              <span className="absolute -top-0.5 -right-0.5 flex items-center justify-center min-w-[16px] h-4 px-1 rounded-full bg-accent-red text-[0.625rem] font-mono font-bold text-white">
                {eventCount > 99 ? '99+' : eventCount}
              </span>
            )}
          </button>

          {/* Notification dropdown panel */}
          {showNotifications && (
            <div className="absolute right-0 top-full mt-2 w-80 max-h-96 bg-bg-elevated border border-border shadow-xl z-50 flex flex-col">
              <div className="flex items-center justify-between px-3 py-2 border-b border-border">
                <span className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary">
                  Events ({eventCount})
                </span>
                <div className="flex items-center gap-1">
                  {eventCount > 0 && (
                    <button
                      onClick={() => dispatch({ type: 'CLEAR_EVENTS' })}
                      className="text-text-muted hover:text-text-primary p-1 transition-colors cursor-pointer"
                      title="Clear all"
                    >
                      <Trash2 size={12} />
                    </button>
                  )}
                  <button
                    onClick={() => setShowNotifications(false)}
                    className="text-text-muted hover:text-text-primary p-1 transition-colors cursor-pointer"
                  >
                    <X size={14} />
                  </button>
                </div>
              </div>
              <div className="flex-1 overflow-y-auto">
                {eventCount === 0 ? (
                  <div className="px-3 py-8 text-center text-text-muted text-xs font-mono">
                    No events yet
                  </div>
                ) : (
                  state.events.slice().reverse().map((evt, i) => {
                    const name = String(evt.name || evt.type || 'event')
                    const ts = evt.timestamp ? String(evt.timestamp) : ''
                    return (
                      <div
                        key={i}
                        className="px-3 py-2 border-b border-border/50 hover:bg-bg-hover transition-colors"
                      >
                        <p className="text-xs font-mono text-text-primary truncate">{name}</p>
                        {ts && <p className="text-[0.625rem] text-text-muted mt-0.5">{ts}</p>}
                      </div>
                    )
                  })
                )}
              </div>
            </div>
          )}
        </div>

        {/* Active sessions counter */}
        <div
          className="flex items-center gap-1.5 px-2 py-1 rounded bg-bg-tertiary text-xs font-mono"
          title={`${state.sessionCount} active session${state.sessionCount !== 1 ? 's' : ''}`}
        >
          <Monitor size={14} className="text-accent-green shrink-0" />
          <span className="text-text-primary">{state.sessionCount}</span>
        </div>

        {/* OPSEC level badge */}
        <div
          className={`flex items-center gap-1.5 px-2 py-1 rounded text-[0.6875rem] font-mono font-semibold uppercase tracking-wide ${opsecBadgeClass}`}
          title={`OPSEC Level: ${state.opsecLevel}`}
        >
          <Shield size={14} className="shrink-0" />
          <span>{state.opsecLevel}</span>
        </div>
      </div>
    </header>
  )
}
