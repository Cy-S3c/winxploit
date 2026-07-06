import {
  useRef,
  useEffect,
  useState,
  useCallback,
  type KeyboardEvent as ReactKeyboardEvent,
  type FormEvent,
} from 'react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { useApp } from '@/context/AppContext'
import { GripHorizontal, TerminalSquare, ChevronUp, ChevronDown } from 'lucide-react'
import api from '@/api/client'

interface TerminalLine {
  text: string
  className: 'output' | 'error' | 'success' | 'info' | 'prompt'
}

/** Built-in commands handled entirely in the browser. */
const BUILTIN_COMMANDS = ['clear', 'help', 'status', 'sessions'] as const
type BuiltinCommand = typeof BUILTIN_COMMANDS[number]

function isBuiltin(cmd: string): cmd is BuiltinCommand {
  return (BUILTIN_COMMANDS as readonly string[]).includes(cmd)
}

export default function BottomPanel() {
  const { state, dispatch } = useApp()
  const expanded = state.terminalExpanded

  const termContainerRef = useRef<HTMLDivElement>(null)
  const termRef = useRef<Terminal | null>(null)
  const fitAddonRef = useRef<FitAddon | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)

  const [commandInput, setCommandInput] = useState('')
  const [history, setHistory] = useState<string[]>([])
  const [historyIndex, setHistoryIndex] = useState(-1)
  const [processing, setProcessing] = useState(false)

  // Initialize xterm
  useEffect(() => {
    if (!expanded || !termContainerRef.current) return

    const term = new Terminal({
      theme: {
        background: '#000000',
        foreground: '#c5c8c6',
        cursor: '#ff143c',
        cursorAccent: '#000000',
        selectionBackground: 'rgba(255,20,60,0.3)',
        selectionForeground: '#ffffff',
        black: '#000000',
        red: '#ff143c',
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
      },
      fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
      fontSize: 13,
      lineHeight: 1.3,
      cursorBlink: true,
      cursorStyle: 'block',
      allowTransparency: true,
      scrollback: 1000,
      disableStdin: true,
      convertEol: true,
    })

    const fitAddon = new FitAddon()
    term.loadAddon(fitAddon)
    term.open(termContainerRef.current)

    // Small delay so container has layout dimensions before fitting
    requestAnimationFrame(() => {
      try {
        fitAddon.fit()
      } catch {
        // Container may not be visible yet
      }
    })

    term.writeln('\x1b[1;31m  Winxploit Terminal\x1b[0m')
    term.writeln('\x1b[90m  Type "help" for available commands.\x1b[0m')
    term.writeln('')

    termRef.current = term
    fitAddonRef.current = fitAddon

    const resizeObserver = new ResizeObserver(() => {
      try {
        fitAddon.fit()
      } catch {
        // ignore
      }
    })
    resizeObserver.observe(termContainerRef.current)

    return () => {
      resizeObserver.disconnect()
      term.dispose()
      termRef.current = null
      fitAddonRef.current = null
    }
  }, [expanded])

  // Re-fit when toggled open
  useEffect(() => {
    if (expanded && fitAddonRef.current) {
      requestAnimationFrame(() => {
        try {
          fitAddonRef.current?.fit()
        } catch {
          // ignore
        }
      })
    }
    if (expanded) {
      inputRef.current?.focus()
    }
  }, [expanded])

  const writeLine = useCallback((text: string, style?: string) => {
    if (!termRef.current) return
    const prefix = style ?? ''
    const suffix = style ? '\x1b[0m' : ''
    termRef.current.writeln(`${prefix}${text}${suffix}`)
  }, [])

  const handleBuiltinCommand = useCallback(
    async (cmd: BuiltinCommand): Promise<TerminalLine[]> => {
      const lines: TerminalLine[] = []

      switch (cmd) {
        case 'clear':
          termRef.current?.clear()
          return []

        case 'help':
          lines.push({ text: '', className: 'output' })
          lines.push({ text: '  Available Commands:', className: 'info' })
          lines.push({ text: '  ──────────────────────────────────', className: 'output' })
          lines.push({ text: '  help          Show this help message', className: 'output' })
          lines.push({ text: '  clear         Clear terminal output', className: 'output' })
          lines.push({ text: '  status        Show framework status', className: 'output' })
          lines.push({ text: '  sessions      List active sessions', className: 'output' })
          lines.push({ text: '', className: 'output' })
          return lines

        case 'status': {
          try {
            const status = await api.getStatus()
            lines.push({ text: '', className: 'output' })
            lines.push({ text: '  Framework Status', className: 'info' })
            lines.push({ text: '  ──────────────────────────────────', className: 'output' })
            lines.push({ text: `  Version:     ${status.version ?? 'unknown'}`, className: 'output' })
            lines.push({ text: `  Workspace:   ${status.workspace ?? 'default'}`, className: 'output' })
            lines.push({ text: `  Sessions:    ${formatSessionCount(status.sessions)}`, className: 'output' })
            lines.push({ text: `  Hosts:       ${status.hosts ?? 0}`, className: 'output' })
            lines.push({ text: `  Modules:     ${status.modules ?? 0}`, className: 'output' })
            lines.push({ text: `  Credentials: ${status.credentials ?? 0}`, className: 'output' })
            lines.push({ text: `  OPSEC:       ${status.opsec_level ?? 'UNKNOWN'}`, className: 'output' })
            lines.push({ text: '', className: 'output' })
          } catch {
            lines.push({ text: '  [!] Failed to retrieve status', className: 'error' })
          }
          return lines
        }

        case 'sessions': {
          try {
            const sessions = await api.getSessions()
            const list = Array.isArray(sessions) ? sessions : []
            lines.push({ text: '', className: 'output' })
            if (list.length === 0) {
              lines.push({ text: '  No active sessions.', className: 'info' })
            } else {
              lines.push({ text: '  Active Sessions', className: 'info' })
              lines.push({ text: '  ──────────────────────────────────', className: 'output' })
              for (const s of list) {
                const host = s.hostname ?? s.host ?? 'unknown'
                const user = s.username ?? 'unknown'
                const transport = s.transport ?? s.type ?? 'unknown'
                const status = s.status ?? 'active'
                lines.push({
                  text: `  [${s.id}] ${user}@${host} (${transport}) - ${status}`,
                  className: status === 'active' ? 'success' : 'output',
                })
              }
            }
            lines.push({ text: '', className: 'output' })
          } catch {
            lines.push({ text: '  [!] Failed to retrieve sessions', className: 'error' })
          }
          return lines
        }
      }
    },
    [],
  )

  const executeCommand = useCallback(
    async (rawInput: string) => {
      const cmd = rawInput.trim()
      if (!cmd) return

      // Push to history
      setHistory(prev => {
        const next = prev.filter(h => h !== cmd)
        next.push(cmd)
        if (next.length > 50) next.shift()
        return next
      })
      setHistoryIndex(-1)

      // Echo the command
      writeLine(`\x1b[1;31m  winxploit >\x1b[0m ${cmd}`)

      setProcessing(true)
      try {
        if (isBuiltin(cmd)) {
          const lines = await handleBuiltinCommand(cmd)
          const colorMap: Record<TerminalLine['className'], string> = {
            output: '',
            error: '\x1b[31m',
            success: '\x1b[32m',
            info: '\x1b[36m',
            prompt: '\x1b[1;31m',
          }
          for (const line of lines) {
            writeLine(line.text, colorMap[line.className])
          }
        } else {
          writeLine(`  \x1b[33m[*] Unknown command: ${cmd}\x1b[0m`)
          writeLine('  \x1b[90mType "help" for available commands.\x1b[0m')
        }
      } catch {
        writeLine('  \x1b[31m[!] Command execution failed\x1b[0m')
      } finally {
        setProcessing(false)
      }
    },
    [writeLine, handleBuiltinCommand],
  )

  const handleSubmit = useCallback(
    (e: FormEvent) => {
      e.preventDefault()
      if (processing) return
      const val = commandInput
      setCommandInput('')
      executeCommand(val)
    },
    [commandInput, processing, executeCommand],
  )

  const handleKeyDown = useCallback(
    (e: ReactKeyboardEvent<HTMLInputElement>) => {
      if (e.key === 'ArrowUp') {
        e.preventDefault()
        if (history.length === 0) return
        const newIndex = historyIndex === -1 ? history.length - 1 : Math.max(0, historyIndex - 1)
        setHistoryIndex(newIndex)
        setCommandInput(history[newIndex] ?? '')
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        if (historyIndex === -1) return
        const newIndex = historyIndex + 1
        if (newIndex >= history.length) {
          setHistoryIndex(-1)
          setCommandInput('')
        } else {
          setHistoryIndex(newIndex)
          setCommandInput(history[newIndex] ?? '')
        }
      }
    },
    [history, historyIndex],
  )

  const togglePanel = useCallback(() => {
    dispatch({ type: 'TOGGLE_TERMINAL' })
  }, [dispatch])

  return (
    <div className={`terminal-panel ${expanded ? 'expanded' : 'collapsed'}`}>
      {/* Toggle bar */}
      <button
        onClick={togglePanel}
        className="panel-toggle w-full"
        aria-label={expanded ? 'Collapse terminal' : 'Expand terminal'}
      >
        <GripHorizontal size={14} className="text-text-muted shrink-0" />
        <TerminalSquare size={14} className="shrink-0" />
        <span className="font-semibold">Terminal</span>
        <div className="flex-1" />
        {expanded ? (
          <ChevronDown size={14} className="text-text-muted" />
        ) : (
          <ChevronUp size={14} className="text-text-muted" />
        )}
      </button>

      {/* Terminal content (only rendered when expanded) */}
      {expanded && (
        <div className="flex flex-col flex-1 min-h-0">
          {/* xterm container */}
          <div ref={termContainerRef} className="flex-1 min-h-0 overflow-hidden" />

          {/* Command input */}
          <form
            onSubmit={handleSubmit}
            className="flex items-center gap-2 px-3 py-1.5 bg-bg-tertiary border-t border-border shrink-0"
          >
            <span className="text-accent-red font-mono text-xs font-bold whitespace-nowrap select-none">
              winxploit &gt;
            </span>
            <input
              ref={inputRef}
              type="text"
              value={commandInput}
              onChange={e => setCommandInput(e.target.value)}
              onKeyDown={handleKeyDown}
              disabled={processing}
              spellCheck={false}
              autoComplete="off"
              placeholder={processing ? 'Processing...' : 'Enter command...'}
              className="
                flex-1 bg-transparent border-none outline-none
                text-text-primary font-mono text-xs
                placeholder:text-text-muted
                disabled:opacity-50
              "
              aria-label="Terminal command input"
            />
          </form>
        </div>
      )}
    </div>
  )
}

/** Formats the sessions field from the status endpoint. */
function formatSessionCount(
  sessions: number | { active?: number; total?: number } | undefined,
): string {
  if (sessions === undefined || sessions === null) return '0'
  if (typeof sessions === 'number') return String(sessions)
  if (typeof sessions === 'object') {
    const active = sessions.active ?? 0
    const total = sessions.total ?? active
    return `${active} active / ${total} total`
  }
  return '0'
}
