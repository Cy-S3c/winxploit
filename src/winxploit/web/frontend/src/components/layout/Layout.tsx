import { useState, useCallback, useEffect, type ReactNode } from 'react'
import { useApp, setToastCallback } from '@/context/AppContext'
import Sidebar from './Sidebar'
import Topbar from './Topbar'
import BottomPanel from './BottomPanel'

interface ToastItem {
  id: number
  type: 'success' | 'error' | 'warning' | 'info'
  title: string
  message?: string
  exiting: boolean
}

let toastIdCounter = 0

export default function Layout({ children }: { children: ReactNode }) {
  const { state } = useApp()
  const [toasts, setToasts] = useState<ToastItem[]>([])

  const removeToast = useCallback((id: number) => {
    setToasts(prev => prev.map(t => (t.id === id ? { ...t, exiting: true } : t)))
    setTimeout(() => {
      setToasts(prev => prev.filter(t => t.id !== id))
    }, 300)
  }, [])

  const addToast = useCallback(
    (type: string, title: string, message?: string) => {
      const id = ++toastIdCounter
      const toast: ToastItem = {
        id,
        type: type as ToastItem['type'],
        title,
        message,
        exiting: false,
      }
      setToasts(prev => [...prev.slice(-4), toast])
      setTimeout(() => removeToast(id), 5000)
    },
    [removeToast],
  )

  useEffect(() => {
    setToastCallback(addToast)
    return () => setToastCallback(null)
  }, [addToast])

  const sidebarWidth = state.sidebarCollapsed ? '64px' : '260px'

  return (
    <div
      className="h-screen w-screen overflow-hidden grid"
      style={{
        gridTemplateColumns: `${sidebarWidth} 1fr`,
        gridTemplateRows: '1fr',
      }}
    >
      {/* Sidebar */}
      <Sidebar />

      {/* Main area */}
      <div className="flex flex-col min-h-0 min-w-0">
        {/* Top bar */}
        <Topbar />

        {/* Scrollable content area */}
        <main className="flex-1 overflow-auto bg-bg-primary p-4 page-enter">
          {children}
        </main>

        {/* Bottom terminal panel */}
        <BottomPanel />
      </div>

      {/* Toast container */}
      <div className="toast-container">
        {toasts.map(toast => (
          <div
            key={toast.id}
            className={`toast ${toast.exiting ? 'exiting' : ''}`}
          >
            <ToastIcon type={toast.type} />
            <div className="flex flex-col gap-0.5 min-w-0 flex-1">
              <span className="text-text-primary text-sm font-medium truncate">
                {toast.title}
              </span>
              {toast.message && (
                <span className="text-text-secondary text-xs truncate">
                  {toast.message}
                </span>
              )}
            </div>
            <button
              onClick={() => removeToast(toast.id)}
              className="text-text-muted hover:text-text-primary text-sm ml-2 shrink-0"
              aria-label="Dismiss notification"
            >
              x
            </button>
          </div>
        ))}
      </div>
    </div>
  )
}

function ToastIcon({ type }: { type: ToastItem['type'] }) {
  const iconMap: Record<ToastItem['type'], { color: string; symbol: string }> = {
    success: { color: 'text-accent-green', symbol: '[+]' },
    error: { color: 'text-danger', symbol: '[!]' },
    warning: { color: 'text-warning', symbol: '[*]' },
    info: { color: 'text-info', symbol: '[i]' },
  }
  const icon = iconMap[type]
  return (
    <span className={`${icon.color} font-mono text-sm font-bold shrink-0`}>
      {icon.symbol}
    </span>
  )
}
