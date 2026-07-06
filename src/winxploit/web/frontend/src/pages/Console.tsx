import { useState, useEffect, useRef, useCallback } from 'react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { Plus, X, ChevronDown, TerminalSquare } from 'lucide-react'
import api, { type SessionData, type CommandResult } from '@/api/client'
import { useApp } from '@/context/AppContext'
import useWebSocket from '@/hooks/useWebSocket'
import { Button, Spinner } from '@/components/ui'

/* ------------------------------------------------------------------ */
/*  Terminal theme                                                     */
/* ------------------------------------------------------------------ */

const XTERM_THEME = {
  background: '#0a0e14',
  foreground: '#c5c8c6',
  cursor: '#ff143c',
  cursorAccent: '#0a0e14',
  selectionBackground: 'rgba(255,20,60,0.3)',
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

/* ------------------------------------------------------------------ */
/*  Tab interface                                                      */
/* ------------------------------------------------------------------ */

interface ConsoleTab {
  id: string
  sessionId: string | null
  label: string
  host: string
}

/* ------------------------------------------------------------------ */
/*  Console page                                                       */
/* ------------------------------------------------------------------ */

export default function Console() {
  const { state, refreshSessions } = useApp()

  const [tabs, setTabs] = useState<ConsoleTab[]>([])
  const [activeTabId, setActiveTabId] = useState<string | null>(null)
  const [executing, setExecuting] = useState(false)
  const [showSessionPicker, setShowSessionPicker] = useState(false)

  const containerRef = useRef<HTMLDivElement>(null)
  const terminalRef = useRef<Terminal | null>(null)
  const fitAddonRef = useRef<FitAddon | null>(null)
  const observerRef = useRef<ResizeObserver | null>(null)
  const historyRef = useRef<string[]>([])
  const historyIdxRef = useRef(-1)
  const inputBufferRef = useRef('')
  const promptLenRef = useRef(0)

  /* ---- Active tab ---- */
  const activeTab = tabs.find((t) => t.id === activeTabId) ?? null
  const activeSessionId = activeTab?.sessionId ?? null

  /* ---- WebSocket refresh ---- */
  useWebSocket('session_opened', () => refreshSessions())
  useWebSocket('session_closed', () => refreshSessions())

  /* ---- Initialize terminal ---- */
  useEffect(() => {
    const el = containerRef.current
    if (!el) return

    const term = new Terminal({
      theme: XTERM_THEME,
      fontFamily: "'JetBrains Mono', monospace",
      fontSize: 14,
      cursorBlink: true,
      cursorStyle: 'block',
      scrollback: 5000,
      convertEol: true,
      allowProposedApi: true,
    })

    const fitAddon = new FitAddon()
    term.loadAddon(fitAddon)
    term.open(el)

    requestAnimationFrame(() => {
      try { fitAddon.fit() } catch { /* not visible yet */ }
    })

    const resizeObserver = new ResizeObserver(() => {
      requestAnimationFrame(() => {
        try { fitAddon.fit() } catch { /* ignore */ }
      })
    })
    resizeObserver.observe(el)

    terminalRef.current = term
    fitAddonRef.current = fitAddon
    observerRef.current = resizeObserver

    return () => {
      resizeObserver.disconnect()
      term.dispose()
      terminalRef.current = null
      fitAddonRef.current = null
      observerRef.current = null
    }
  }, [])

  /* ---- Write prompt ---- */
  const writePrompt = useCallback(() => {
    const term = terminalRef.current
    if (!term) return
    const label = activeTab ? `${activeTab.host}` : 'local'
    const prompt = `\x1b[1;31mwxploit\x1b[0m(\x1b[36m${label}\x1b[0m) > `
    term.write(prompt)
    // Track raw prompt length for cursor math (strip ANSI)
    promptLenRef.current = `wxploit(${label}) > `.length
  }, [activeTab])

  /* ---- Show welcome and prompt on tab switch ---- */
  useEffect(() => {
    const term = terminalRef.current
    if (!term) return
    term.clear()
    if (!activeTab) {
      term.writeln('\x1b[1;31m  Winxploit Console\x1b[0m')
      term.writeln('\x1b[90m  Select or create a session tab to begin.\x1b[0m')
      term.writeln('')
    } else {
      term.writeln(
        `\x1b[90m--- Session: \x1b[36m${activeTab.label}\x1b[90m (${activeTab.sessionId ?? 'local'}) ---\x1b[0m`,
      )
      term.writeln('')
    }
    inputBufferRef.current = ''
    historyIdxRef.current = -1
    writePrompt()
    term.focus()
  }, [activeTabId, activeTab, writePrompt])

  /* ---- Execute command ---- */
  const executeCommand = useCallback(
    async (cmd: string) => {
      const term = terminalRef.current
      if (!term || !cmd.trim()) return

      historyRef.current.unshift(cmd)
      if (historyRef.current.length > 200) historyRef.current.pop()
      historyIdxRef.current = -1

      if (!activeSessionId) {
        term.writeln('\r\n\x1b[33m[!] No active session. Select a session first.\x1b[0m')
        writePrompt()
        return
      }

      setExecuting(true)
      term.writeln('')

      try {
        const result: CommandResult = await api.executeCommand(activeSessionId, cmd)
        if (result.stdout) {
          const lines = result.stdout.split('\n')
          for (const line of lines) {
            term.writeln(line)
          }
        }
        if (result.stderr) {
          const lines = result.stderr.split('\n')
          for (const line of lines) {
            term.writeln(`\x1b[31m${line}\x1b[0m`)
          }
        }
        if (result.return_code !== undefined && result.return_code !== 0) {
          term.writeln(`\x1b[90m[exit code: ${result.return_code}]\x1b[0m`)
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Command execution failed'
        term.writeln(`\x1b[1;31m[ERROR]\x1b[0m ${msg}`)
      } finally {
        setExecuting(false)
        writePrompt()
      }
    },
    [activeSessionId, writePrompt],
  )

  /* ---- Key handler ---- */
  useEffect(() => {
    const term = terminalRef.current
    if (!term) return

    const disposable = term.onKey(({ key, domEvent }) => {
      if (executing) return

      const code = domEvent.keyCode

      // Enter
      if (code === 13) {
        const cmd = inputBufferRef.current
        inputBufferRef.current = ''
        executeCommand(cmd)
        return
      }

      // Backspace
      if (code === 8) {
        if (inputBufferRef.current.length > 0) {
          inputBufferRef.current = inputBufferRef.current.slice(0, -1)
          term.write('\b \b')
        }
        return
      }

      // ArrowUp
      if (code === 38) {
        const history = historyRef.current
        if (history.length === 0) return
        const newIdx = Math.min(historyIdxRef.current + 1, history.length - 1)
        historyIdxRef.current = newIdx
        // Clear current input
        const clearLen = inputBufferRef.current.length
        term.write('\b \b'.repeat(clearLen))
        inputBufferRef.current = history[newIdx]
        term.write(inputBufferRef.current)
        return
      }

      // ArrowDown
      if (code === 40) {
        const history = historyRef.current
        if (historyIdxRef.current <= 0) {
          historyIdxRef.current = -1
          const clearLen = inputBufferRef.current.length
          term.write('\b \b'.repeat(clearLen))
          inputBufferRef.current = ''
          return
        }
        historyIdxRef.current -= 1
        const clearLen = inputBufferRef.current.length
        term.write('\b \b'.repeat(clearLen))
        inputBufferRef.current = history[historyIdxRef.current]
        term.write(inputBufferRef.current)
        return
      }

      // Ignore other control keys
      if (domEvent.ctrlKey || domEvent.altKey || domEvent.metaKey) return
      if (key.length === 1 && code >= 32) {
        inputBufferRef.current += key
        term.write(key)
      }
    })

    return () => disposable.dispose()
  }, [executing, executeCommand])

  /* ---- Tab management ---- */
  const addTab = useCallback(
    (session: SessionData | null) => {
      const id = `tab-${Date.now()}`
      const tab: ConsoleTab = {
        id,
        sessionId: session?.id ?? null,
        label: session
          ? session.hostname || session.host || session.id.slice(0, 8)
          : 'Local',
        host: session?.hostname || session?.host || 'local',
      }
      setTabs((prev) => [...prev, tab])
      setActiveTabId(id)
      setShowSessionPicker(false)
    },
    [],
  )

  const closeTab = useCallback(
    (tabId: string) => {
      setTabs((prev) => {
        const next = prev.filter((t) => t.id !== tabId)
        if (activeTabId === tabId) {
          setActiveTabId(next.length > 0 ? next[next.length - 1].id : null)
        }
        return next
      })
    },
    [activeTabId],
  )

  /* ---- No sessions placeholder ---- */
  const hasSessions = state.sessions.length > 0

  return (
    <div className="page-enter flex flex-col h-full overflow-hidden">
      {/* ---- Tab bar ---- */}
      <div className="flex items-center bg-bg-secondary border-b border-border shrink-0 h-9">
        <div className="flex items-center overflow-x-auto flex-1">
          {tabs.map((tab) => (
            <div
              key={tab.id}
              onClick={() => setActiveTabId(tab.id)}
              className={`group flex items-center gap-2 px-3 h-9 cursor-pointer border-r border-border text-xs font-mono transition-colors select-none ${
                tab.id === activeTabId
                  ? 'bg-bg-primary text-text-bright border-b border-b-accent-red'
                  : 'text-text-muted hover:bg-bg-hover hover:text-text-secondary'
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full shrink-0 ${
                  tab.sessionId ? 'bg-accent-green shadow-[0_0_4px_rgba(0,255,65,0.5)]' : 'bg-text-muted'
                }`}
              />
              <span className="truncate max-w-32">{tab.label}</span>
              <button
                onClick={(e) => {
                  e.stopPropagation()
                  closeTab(tab.id)
                }}
                className="opacity-0 group-hover:opacity-100 hover:text-accent-red transition-opacity cursor-pointer p-0"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
          ))}
        </div>

        {/* Add tab */}
        <div className="relative shrink-0">
          <button
            onClick={() => setShowSessionPicker(!showSessionPicker)}
            className="h-9 w-9 flex items-center justify-center text-text-muted hover:text-accent-green hover:bg-bg-hover transition-colors cursor-pointer"
            title="New tab"
          >
            <Plus className="h-4 w-4" />
          </button>

          {showSessionPicker && (
            <div className="absolute right-0 top-9 z-20 w-64 bg-bg-elevated border border-border shadow-[0_8px_24px_rgba(0,0,0,0.4)]">
              <div className="px-3 py-2 border-b border-border">
                <p className="text-[0.625rem] font-mono uppercase tracking-wider text-text-muted">
                  Select Session
                </p>
              </div>
              {state.sessions.length === 0 ? (
                <p className="px-3 py-3 text-xs text-text-muted font-mono">
                  No sessions available.
                </p>
              ) : (
                <div className="max-h-48 overflow-y-auto">
                  {state.sessions.map((s) => (
                    <button
                      key={s.id}
                      onClick={() => addTab(s)}
                      className="w-full text-left px-3 py-2 text-xs font-mono hover:bg-bg-hover transition-colors cursor-pointer flex items-center gap-2"
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full shrink-0 ${
                          s.status === 'active'
                            ? 'bg-accent-green'
                            : 'bg-danger'
                        }`}
                      />
                      <span className="text-text-bright truncate">
                        {s.hostname || s.host || s.id.slice(0, 8)}
                      </span>
                      <span className="text-text-muted ml-auto">
                        {s.username ?? ''}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Session selector */}
        {activeTab && hasSessions && (
          <div className="shrink-0 px-2 border-l border-border flex items-center gap-1">
            <ChevronDown className="h-3 w-3 text-text-muted" />
            <select
              value={activeSessionId ?? ''}
              onChange={(e) => {
                const sid = e.target.value || null
                const session = state.sessions.find((s) => s.id === sid)
                setTabs((prev) =>
                  prev.map((t) =>
                    t.id === activeTabId
                      ? {
                          ...t,
                          sessionId: sid,
                          label: session
                            ? session.hostname || session.host || session.id.slice(0, 8)
                            : 'Local',
                          host: session?.hostname || session?.host || 'local',
                        }
                      : t,
                  ),
                )
              }}
              className="bg-transparent text-xs font-mono text-text-secondary border-none outline-none cursor-pointer h-7 appearance-none pr-2"
            >
              <option value="" className="bg-bg-elevated">
                -- none --
              </option>
              {state.sessions.map((s) => (
                <option key={s.id} value={s.id} className="bg-bg-elevated">
                  {s.hostname || s.host || s.id.slice(0, 8)}
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Executing indicator */}
        {executing && (
          <div className="shrink-0 px-2">
            <Spinner size="sm" />
          </div>
        )}
      </div>

      {/* ---- Terminal area ---- */}
      {tabs.length === 0 ? (
        <div className="flex-1 flex flex-col items-center justify-center gap-4 bg-bg-primary">
          <TerminalSquare className="h-12 w-12 text-text-muted" />
          <p className="text-sm font-mono text-text-muted">
            {hasSessions
              ? 'No active tabs. Click + to create a terminal tab.'
              : 'No active sessions. Create a session to begin.'}
          </p>
          {hasSessions && (
            <Button
              variant="primary"
              size="sm"
              icon={<Plus />}
              onClick={() => setShowSessionPicker(true)}
            >
              New Tab
            </Button>
          )}
        </div>
      ) : (
        <div ref={containerRef} className="flex-1 bg-bg-primary min-h-0" />
      )}
    </div>
  )
}
