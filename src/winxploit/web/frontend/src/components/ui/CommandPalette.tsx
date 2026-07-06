import { useState, useEffect, useCallback, useRef, useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { clsx } from 'clsx'
import {
  Search,
  LayoutDashboard,
  Terminal,
  MonitorDot,
  Server,
  Boxes,
  Key,
  Package,
  GitBranch,
  Shield,
  FileText,
  Settings,
  RefreshCw,
  Wifi,
  TerminalSquare,
} from 'lucide-react'
import wsClient from '../../api/websocket'
import { useApp } from '../../context/AppContext'

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

interface PaletteCommand {
  id: string
  label: string
  category: 'navigation' | 'utility'
  icon: React.ReactNode
  action: () => void
  keywords?: string[]
}

/* ------------------------------------------------------------------ */
/*  Component                                                          */
/* ------------------------------------------------------------------ */

export default function CommandPalette() {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [selectedIndex, setSelectedIndex] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const navigate = useNavigate()
  const { dispatch, refreshStatus, refreshSessions } = useApp()

  /* ---- Build command list ---- */
  const commands = useMemo<PaletteCommand[]>(() => {
    const nav = (path: string, label: string, icon: React.ReactNode, keywords: string[] = []): PaletteCommand => ({
      id: `nav:${path}`,
      label: `Go to ${label}`,
      category: 'navigation',
      icon,
      action: () => { navigate(path); setOpen(false) },
      keywords,
    })

    return [
      // Navigation
      nav('/dashboard', 'Dashboard', <LayoutDashboard className="h-4 w-4" />, ['home', 'overview']),
      nav('/console', 'Console', <Terminal className="h-4 w-4" />, ['cli', 'terminal', 'shell']),
      nav('/sessions', 'Sessions', <MonitorDot className="h-4 w-4" />, ['agents', 'connections']),
      nav('/hosts', 'Hosts', <Server className="h-4 w-4" />, ['targets', 'machines', 'ip']),
      nav('/modules', 'Modules', <Boxes className="h-4 w-4" />, ['exploits', 'payloads']),
      nav('/credentials', 'Credentials', <Key className="h-4 w-4" />, ['creds', 'passwords', 'hashes']),
      nav('/loot', 'Loot', <Package className="h-4 w-4" />, ['files', 'artifacts']),
      nav('/attack-graph', 'Attack Graph', <GitBranch className="h-4 w-4" />, ['graph', 'path', 'network']),
      nav('/opsec', 'OPSEC', <Shield className="h-4 w-4" />, ['security', 'stealth', 'detection']),
      nav('/reports', 'Reports', <FileText className="h-4 w-4" />, ['export', 'pdf']),
      nav('/settings', 'Settings', <Settings className="h-4 w-4" />, ['config', 'preferences']),

      // Utilities
      {
        id: 'util:refresh',
        label: 'Refresh Data',
        category: 'utility',
        icon: <RefreshCw className="h-4 w-4" />,
        action: () => {
          refreshStatus()
          refreshSessions()
          setOpen(false)
        },
        keywords: ['reload', 'update'],
      },
      {
        id: 'util:reconnect-ws',
        label: 'Reconnect WebSocket',
        category: 'utility',
        icon: <Wifi className="h-4 w-4" />,
        action: () => {
          wsClient.disconnect()
          setTimeout(() => wsClient.connect(), 200)
          setOpen(false)
        },
        keywords: ['socket', 'connection'],
      },
      {
        id: 'util:toggle-terminal',
        label: 'Toggle Terminal',
        category: 'utility',
        icon: <TerminalSquare className="h-4 w-4" />,
        action: () => {
          dispatch({ type: 'TOGGLE_TERMINAL' })
          setOpen(false)
        },
        keywords: ['panel', 'bottom'],
      },
    ]
  }, [navigate, dispatch, refreshStatus, refreshSessions])

  /* ---- Filter ---- */
  const filtered = useMemo(() => {
    if (!query.trim()) return commands
    const q = query.toLowerCase()
    return commands.filter(
      (cmd) =>
        cmd.label.toLowerCase().includes(q) ||
        cmd.keywords?.some((kw) => kw.includes(q)),
    )
  }, [commands, query])

  /* ---- Reset selection on filter change ---- */
  useEffect(() => {
    setSelectedIndex(0)
  }, [filtered.length])

  /* ---- Scroll active item into view ---- */
  useEffect(() => {
    if (!listRef.current) return
    const active = listRef.current.querySelector('[data-active="true"]')
    if (active) {
      active.scrollIntoView({ block: 'nearest' })
    }
  }, [selectedIndex])

  /* ---- Global hotkey ---- */
  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault()
        setOpen((prev) => !prev)
      }
    }
    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [])

  /* ---- Focus input when opened ---- */
  useEffect(() => {
    if (open) {
      setQuery('')
      setSelectedIndex(0)
      // Slight delay so the DOM is rendered before we focus
      requestAnimationFrame(() => inputRef.current?.focus())
    }
  }, [open])

  /* ---- Keyboard navigation inside palette ---- */
  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      switch (e.key) {
        case 'ArrowDown':
          e.preventDefault()
          setSelectedIndex((prev) => (prev + 1) % Math.max(filtered.length, 1))
          break
        case 'ArrowUp':
          e.preventDefault()
          setSelectedIndex((prev) =>
            prev <= 0 ? Math.max(filtered.length - 1, 0) : prev - 1,
          )
          break
        case 'Enter':
          e.preventDefault()
          if (filtered[selectedIndex]) {
            filtered[selectedIndex].action()
          }
          break
        case 'Escape':
          e.preventDefault()
          setOpen(false)
          break
      }
    },
    [filtered, selectedIndex],
  )

  if (!open) return null

  /* ---- Group commands by category ---- */
  const navItems = filtered.filter((c) => c.category === 'navigation')
  const utilItems = filtered.filter((c) => c.category === 'utility')

  /** Compute the flat index offset for utility group */
  const utilOffset = navItems.length

  return (
    <>
      {/* Backdrop */}
      <div
        className="cmd-palette-backdrop"
        onClick={() => setOpen(false)}
        aria-hidden
      />

      {/* Dialog */}
      <div className="cmd-palette-dialog" onKeyDown={handleKeyDown}>
        {/* Search input */}
        <div className="flex items-center gap-2 px-4 py-3 border-b border-border">
          <Search className="h-4 w-4 text-text-muted shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Type a command..."
            className="flex-1 bg-transparent text-sm text-text-primary placeholder:text-text-muted outline-none font-mono"
          />
          <kbd className="text-[0.625rem] text-text-muted border border-border px-1.5 py-0.5 font-mono leading-none">
            ESC
          </kbd>
        </div>

        {/* Results */}
        <div ref={listRef} className="overflow-y-auto max-h-[340px] py-1">
          {filtered.length === 0 && (
            <p className="px-4 py-6 text-sm text-text-muted text-center font-mono">
              No matching commands.
            </p>
          )}

          {navItems.length > 0 && (
            <CommandGroup label="Navigation">
              {navItems.map((cmd, i) => (
                <CommandRow
                  key={cmd.id}
                  command={cmd}
                  active={selectedIndex === i}
                  onSelect={cmd.action}
                  onHover={() => setSelectedIndex(i)}
                />
              ))}
            </CommandGroup>
          )}

          {utilItems.length > 0 && (
            <CommandGroup label="Utilities">
              {utilItems.map((cmd, i) => (
                <CommandRow
                  key={cmd.id}
                  command={cmd}
                  active={selectedIndex === utilOffset + i}
                  onSelect={cmd.action}
                  onHover={() => setSelectedIndex(utilOffset + i)}
                />
              ))}
            </CommandGroup>
          )}
        </div>

        {/* Footer hint */}
        <div className="flex items-center gap-4 px-4 py-2 border-t border-border text-[0.625rem] text-text-muted font-mono">
          <span>
            <kbd className="border border-border px-1 py-px mr-0.5">↑↓</kbd> navigate
          </span>
          <span>
            <kbd className="border border-border px-1 py-px mr-0.5">↵</kbd> select
          </span>
          <span>
            <kbd className="border border-border px-1 py-px mr-0.5">esc</kbd> close
          </span>
        </div>
      </div>
    </>
  )
}

/* ------------------------------------------------------------------ */
/*  Sub-components                                                     */
/* ------------------------------------------------------------------ */

function CommandGroup({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <p className="px-4 pt-2 pb-1 text-[0.625rem] font-mono uppercase tracking-widest text-text-muted">
        {label}
      </p>
      {children}
    </div>
  )
}

function CommandRow({
  command,
  active,
  onSelect,
  onHover,
}: {
  command: PaletteCommand
  active: boolean
  onSelect: () => void
  onHover: () => void
}) {
  return (
    <div
      data-active={active}
      onClick={onSelect}
      onMouseEnter={onHover}
      className={clsx(
        'flex items-center gap-3 px-4 py-2 cursor-pointer text-sm font-mono transition-colors duration-75',
        active
          ? 'bg-bg-hover text-text-bright'
          : 'text-text-secondary hover:bg-bg-hover hover:text-text-primary',
      )}
    >
      <span className="shrink-0 text-text-muted">{command.icon}</span>
      <span>{command.label}</span>
    </div>
  )
}
