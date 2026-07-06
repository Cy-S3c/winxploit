import { useState, useCallback, useEffect, useRef, createContext, useContext, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { clsx } from 'clsx'
import { X, CheckCircle2, AlertTriangle, XCircle, Info } from 'lucide-react'
import { setToastCallback } from '../../context/AppContext'

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

type ToastType = 'success' | 'error' | 'warning' | 'info'

interface ToastItem {
  id: number
  type: ToastType
  title: string
  message?: string
  exiting: boolean
}

interface ToastContextValue {
  toast: (type: ToastType, title: string, message?: string) => void
}

/* ------------------------------------------------------------------ */
/*  Visuals                                                            */
/* ------------------------------------------------------------------ */

const icons: Record<ToastType, ReactNode> = {
  success: <CheckCircle2 className="h-4 w-4 text-accent-green shrink-0" />,
  error: <XCircle className="h-4 w-4 text-danger shrink-0" />,
  warning: <AlertTriangle className="h-4 w-4 text-accent-amber shrink-0" />,
  info: <Info className="h-4 w-4 text-accent-blue shrink-0" />,
}

const borderColors: Record<ToastType, string> = {
  success: 'border-l-accent-green',
  error: 'border-l-danger',
  warning: 'border-l-accent-amber',
  info: 'border-l-accent-blue',
}

/* ------------------------------------------------------------------ */
/*  Context                                                            */
/* ------------------------------------------------------------------ */

const ToastContext = createContext<ToastContextValue | null>(null)

/**
 * Hook to push toast notifications from anywhere in the component tree.
 *
 * @example
 *   const { toast } = useToast()
 *   toast('success', 'Session opened', 'Target 10.0.0.5')
 */
export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext)
  if (!ctx) throw new Error('useToast must be used within a ToastContainer')
  return ctx
}

/* ------------------------------------------------------------------ */
/*  Container                                                          */
/* ------------------------------------------------------------------ */

const AUTO_DISMISS_MS = 5_000
const EXIT_ANIM_MS = 300

let idCounter = 0

export function ToastContainer({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([])
  const timersRef = useRef<Map<number, ReturnType<typeof setTimeout>>>(new Map())

  /** Start the exit animation then remove after animation completes */
  const dismiss = useCallback((id: number) => {
    setToasts((prev) => prev.map((t) => (t.id === id ? { ...t, exiting: true } : t)))
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id))
    }, EXIT_ANIM_MS)
  }, [])

  /** Push a new toast */
  const push = useCallback(
    (type: ToastType, title: string, message?: string) => {
      const id = ++idCounter
      setToasts((prev) => [...prev, { id, type, title, message, exiting: false }])

      // Auto-dismiss
      const timer = setTimeout(() => {
        timersRef.current.delete(id)
        dismiss(id)
      }, AUTO_DISMISS_MS)
      timersRef.current.set(id, timer)
    },
    [dismiss],
  )

  /** Wire into AppContext's global notify callback */
  useEffect(() => {
    setToastCallback((type, title, message) => {
      push(type as ToastType, title, message)
    })
    return () => setToastCallback(null)
  }, [push])

  /** Clean up timers on unmount */
  useEffect(() => {
    return () => {
      timersRef.current.forEach((t) => clearTimeout(t))
    }
  }, [])

  const handleClose = useCallback(
    (id: number) => {
      const timer = timersRef.current.get(id)
      if (timer) {
        clearTimeout(timer)
        timersRef.current.delete(id)
      }
      dismiss(id)
    },
    [dismiss],
  )

  const contextValue: ToastContextValue = { toast: push }

  return (
    <ToastContext.Provider value={contextValue}>
      {children}
      {createPortal(
        <div className="toast-container" aria-live="polite">
          {toasts.map((t) => (
            <div
              key={t.id}
              className={clsx(
                'toast border-l-2',
                borderColors[t.type],
                t.exiting && 'exiting',
              )}
            >
              {icons[t.type]}
              <div className="flex-1 min-w-0">
                <p className="text-xs font-mono font-semibold text-text-primary leading-tight">
                  {t.title}
                </p>
                {t.message && (
                  <p className="text-xs text-text-secondary mt-0.5 leading-snug truncate">
                    {t.message}
                  </p>
                )}
              </div>
              <button
                onClick={() => handleClose(t.id)}
                className="text-text-muted hover:text-text-primary transition-colors shrink-0 cursor-pointer"
                aria-label="Dismiss"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>,
        document.body,
      )}
    </ToastContext.Provider>
  )
}
