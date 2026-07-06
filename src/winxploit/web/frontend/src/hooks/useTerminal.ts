import { useEffect, useRef, useState, useCallback, type RefObject } from 'react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'

interface UseTerminalResult {
  terminal: Terminal | null
  writeln: (text: string) => void
  clear: () => void
  focus: () => void
}

const TERMINAL_THEME = {
  background: '#000000',
  foreground: '#c5c8c6',
  cursor: '#ff143c',
  cursorAccent: '#000000',
  selectionBackground: 'rgba(255, 20, 60, 0.3)',
  selectionForeground: '#ffffff',
  black: '#0a0e14',
  red: '#ff4444',
  green: '#00ff41',
  yellow: '#ffb627',
  blue: '#00b4d8',
  magenta: '#b388ff',
  cyan: '#00b4d8',
  white: '#c5c8c6',
  brightBlack: '#5c6370',
  brightRed: '#ff143c',
  brightGreen: '#00ff41',
  brightYellow: '#ffb627',
  brightBlue: '#00b4d8',
  brightMagenta: '#b388ff',
  brightCyan: '#00b4d8',
  brightWhite: '#e6edf3',
} as const

/**
 * Manages an xterm.js Terminal instance attached to a container element.
 *
 * Creates the terminal on mount, fits it to the container, observes resize
 * events via ResizeObserver, and disposes everything on unmount.
 */
export default function useTerminal(
  containerRef: RefObject<HTMLDivElement | null>,
): UseTerminalResult {
  const [terminal, setTerminal] = useState<Terminal | null>(null)
  const fitAddonRef = useRef<FitAddon | null>(null)
  const terminalRef = useRef<Terminal | null>(null)
  const observerRef = useRef<ResizeObserver | null>(null)

  useEffect(() => {
    const container = containerRef.current
    if (!container) return

    const term = new Terminal({
      theme: TERMINAL_THEME,
      fontFamily: "'JetBrains Mono', 'Fira Code', 'Cascadia Code', monospace",
      fontSize: 13,
      lineHeight: 1.3,
      cursorBlink: true,
      cursorStyle: 'bar',
      scrollback: 5000,
      allowProposedApi: true,
      convertEol: true,
    })

    const fitAddon = new FitAddon()
    term.loadAddon(fitAddon)
    term.open(container)

    // Defer the initial fit to ensure the container has rendered dimensions.
    requestAnimationFrame(() => {
      try {
        fitAddon.fit()
      } catch {
        // Container may not be visible yet.
      }
    })

    fitAddonRef.current = fitAddon
    terminalRef.current = term
    setTerminal(term)

    // Re-fit on container resize.
    const resizeObserver = new ResizeObserver(() => {
      requestAnimationFrame(() => {
        try {
          fitAddon.fit()
        } catch {
          // Ignore fit errors when element is hidden / zero-size.
        }
      })
    })
    resizeObserver.observe(container)
    observerRef.current = resizeObserver

    return () => {
      resizeObserver.disconnect()
      observerRef.current = null
      fitAddonRef.current = null
      terminalRef.current = null
      term.dispose()
      setTerminal(null)
    }
  }, [containerRef])

  const writeln = useCallback((text: string) => {
    terminalRef.current?.writeln(text)
  }, [])

  const clear = useCallback(() => {
    terminalRef.current?.clear()
  }, [])

  const focus = useCallback(() => {
    terminalRef.current?.focus()
  }, [])

  return { terminal, writeln, clear, focus }
}
