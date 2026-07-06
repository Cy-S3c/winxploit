import { useState, useMemo, useCallback, useEffect } from 'react'
import {
  Key,
  Eye,
  EyeOff,
  Plug,
  Trash2,
  Plus,
  FolderOpen,
  Check,
  Type,
  Terminal,
  Palette,
  Info,
  Github,
  ExternalLink,
} from 'lucide-react'
import api, { type WorkspaceData } from '@/api/client'
import { useApp } from '@/context/AppContext'
import useApi from '@/hooks/useApi'
import { Card, Badge, Button, DataTable, Modal, Spinner, StatusIndicator } from '@/components/ui'
import type { Column } from '@/components/ui'

/* ------------------------------------------------------------------ */
/*  Local storage keys                                                 */
/* ------------------------------------------------------------------ */

const LS_FONT_SIZE = 'wx_pref_font_size'
const LS_TERMINAL_FONT_SIZE = 'wx_pref_terminal_font_size'

function getStoredFontSize(): string {
  return localStorage.getItem(LS_FONT_SIZE) ?? '14'
}

function getStoredTerminalFontSize(): string {
  return localStorage.getItem(LS_TERMINAL_FONT_SIZE) ?? '14'
}

/* ------------------------------------------------------------------ */
/*  Settings page                                                      */
/* ------------------------------------------------------------------ */

export default function Settings() {
  const { state, notify, refreshStatus } = useApp()

  /* ---- API Connection state ---- */
  const [apiKey, setApiKey] = useState(api.getToken())
  const [showKey, setShowKey] = useState(false)
  const [testingConnection, setTestingConnection] = useState(false)

  /* ---- Workspace state ---- */
  const [createModalOpen, setCreateModalOpen] = useState(false)
  const [newWorkspaceName, setNewWorkspaceName] = useState('')
  const [newWorkspaceDesc, setNewWorkspaceDesc] = useState('')
  const [newWorkspaceTarget, setNewWorkspaceTarget] = useState('')
  const [deleteTarget, setDeleteTarget] = useState<WorkspaceData | null>(null)
  const [switchingWorkspace, setSwitchingWorkspace] = useState<string | null>(null)

  /* ---- Preferences ---- */
  const [fontSize, setFontSize] = useState(getStoredFontSize)
  const [terminalFontSize, setTerminalFontSize] = useState(getStoredTerminalFontSize)

  /* ---- Workspace data ---- */
  const {
    data: workspaces,
    loading: wsLoading,
    refetch: refetchWorkspaces,
  } = useApi<WorkspaceData[]>(
    (signal) => api.request<WorkspaceData[]>('GET', '/api/v1/workspaces', undefined, signal),
    [],
  )

  const workspaceList = useMemo(
    () => (workspaces ?? []) as (WorkspaceData & Record<string, unknown>)[],
    [workspaces],
  )

  /* ---- Save font preferences ---- */
  useEffect(() => {
    localStorage.setItem(LS_FONT_SIZE, fontSize)
    document.documentElement.style.fontSize = `${fontSize}px`
  }, [fontSize])

  useEffect(() => {
    localStorage.setItem(LS_TERMINAL_FONT_SIZE, terminalFontSize)
  }, [terminalFontSize])

  /* ---- API Key handlers ---- */
  const handleSetKey = useCallback(() => {
    api.setToken(apiKey)
    notify('success', 'API Key Set', 'API key has been saved.')
  }, [apiKey, notify])

  const handleClearKey = useCallback(() => {
    api.clearToken()
    setApiKey('')
    notify('info', 'API Key Cleared')
  }, [notify])

  const handleTestConnection = useCallback(async () => {
    setTestingConnection(true)
    try {
      await api.getHealth()
      notify('success', 'Connection OK', 'Successfully connected to the Winxploit API.')
    } catch (err) {
      notify('error', 'Connection Failed', err instanceof Error ? err.message : 'Unable to reach API.')
    } finally {
      setTestingConnection(false)
    }
  }, [notify])

  /* ---- Workspace handlers ---- */
  const handleCreateWorkspace = useCallback(async () => {
    const name = newWorkspaceName.trim()
    if (!name) return
    try {
      const payload: Record<string, unknown> = { name }
      const desc = newWorkspaceDesc.trim()
      const target = newWorkspaceTarget.trim()
      if (desc) payload.description = desc
      if (target) payload.target_range = target
      await api.createWorkspace(payload)
      notify('success', 'Workspace Created', `Workspace "${name}" has been created.`)
      setNewWorkspaceName('')
      setNewWorkspaceDesc('')
      setNewWorkspaceTarget('')
      setCreateModalOpen(false)
      await refetchWorkspaces()
    } catch (err) {
      notify('error', 'Creation Failed', err instanceof Error ? err.message : 'Unknown error')
    }
  }, [newWorkspaceName, newWorkspaceDesc, newWorkspaceTarget, notify, refetchWorkspaces])

  const handleSwitchWorkspace = useCallback(
    async (name: string) => {
      setSwitchingWorkspace(name)
      try {
        await api.switchWorkspace(name)
        await refreshStatus()
        notify('success', 'Workspace Switched', `Active workspace is now "${name}".`)
        await refetchWorkspaces()
      } catch (err) {
        notify('error', 'Switch Failed', err instanceof Error ? err.message : 'Unknown error')
      } finally {
        setSwitchingWorkspace(null)
      }
    },
    [notify, refreshStatus, refetchWorkspaces],
  )

  const handleDeleteWorkspace = useCallback(async () => {
    if (!deleteTarget) return
    try {
      await api.deleteWorkspace(deleteTarget.name)
      notify('success', 'Workspace Deleted', `"${deleteTarget.name}" has been removed.`)
      setDeleteTarget(null)
      await refetchWorkspaces()
      await refreshStatus()
    } catch (err) {
      notify('error', 'Delete Failed', err instanceof Error ? err.message : 'Unknown error')
    }
  }, [deleteTarget, notify, refetchWorkspaces, refreshStatus])

  /* ---- Workspace table columns ---- */
  const workspaceColumns: Column<WorkspaceData & Record<string, unknown>>[] = useMemo(
    () => [
      {
        key: 'name',
        label: 'Name',
        sortable: true,
        render: (v) => (
          <span className="font-mono text-text-bright text-xs">{String(v ?? '--')}</span>
        ),
      },
      {
        key: 'active',
        label: 'Active',
        render: (v, row) => {
          const isActive = v === true || row.name === state.workspace
          return isActive ? (
            <StatusIndicator status="connected" label="Active" />
          ) : (
            <span className="text-text-muted text-xs font-mono">--</span>
          )
        },
      },
      {
        key: 'created_at',
        label: 'Created',
        sortable: true,
        render: (v) => (
          <span className="text-text-secondary text-xs font-mono">
            {v ? new Date(String(v)).toLocaleString() : '--'}
          </span>
        ),
      },
      {
        key: 'db_path',
        label: 'Actions',
        render: (_, row) => {
          const isActive = row.active === true || row.name === state.workspace
          const isSwitching = switchingWorkspace === row.name
          return (
            <div className="flex items-center gap-1">
              {!isActive && (
                <Button
                  variant="ghost"
                  size="sm"
                  loading={isSwitching}
                  icon={<FolderOpen className="h-3.5 w-3.5" />}
                  onClick={(e) => {
                    e.stopPropagation()
                    handleSwitchWorkspace(row.name)
                  }}
                >
                  Switch
                </Button>
              )}
              {!isActive && (
                <Button
                  variant="ghost"
                  size="sm"
                  icon={<Trash2 className="h-3.5 w-3.5 text-accent-red" />}
                  onClick={(e) => {
                    e.stopPropagation()
                    setDeleteTarget(row as WorkspaceData)
                  }}
                />
              )}
              {isActive && (
                <Badge variant="success" size="sm">Current</Badge>
              )}
            </div>
          )
        },
      },
    ],
    [state.workspace, switchingWorkspace, handleSwitchWorkspace],
  )

  /* ---- Font size selector ---- */
  const FontSizeSelector = ({
    value,
    onChange,
    options,
  }: {
    value: string
    onChange: (v: string) => void
    options: string[]
  }) => (
    <div className="flex items-center gap-1">
      {options.map((opt) => (
        <button
          key={opt}
          onClick={() => onChange(opt)}
          className={`
            px-3 py-1.5 text-xs font-mono rounded-sm border transition-all cursor-pointer
            ${value === opt
              ? 'border-accent-red bg-accent-red/10 text-text-bright shadow-[0_0_8px_rgba(255,20,60,0.15)]'
              : 'border-border bg-bg-surface text-text-secondary hover:border-border-light'
            }
          `}
        >
          {opt}px
        </button>
      ))}
    </div>
  )

  return (
    <div className="page-enter flex flex-col gap-6 p-6 overflow-y-auto h-full">
      {/* ---- Header ---- */}
      <div>
        <h1 className="text-lg font-mono font-bold uppercase tracking-wider text-text-bright">
          Settings
        </h1>
        <p className="text-xs text-text-muted font-mono mt-0.5">
          Configuration and preferences
        </p>
      </div>

      {/* ---- API Connection ---- */}
      <Card title="API Connection">
        <div className="space-y-4">
          {/* Connection status */}
          <div className="flex items-center gap-3">
            <StatusIndicator
              status={state.connected ? 'connected' : 'disconnected'}
              label={state.connected ? 'Connected' : 'Disconnected'}
              size="md"
            />
          </div>

          {/* API Key input */}
          <div>
            <label className="block text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary mb-2">
              API Key
            </label>
            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <Key className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-text-muted" />
                <input
                  type={showKey ? 'text' : 'password'}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="Enter API key..."
                  className="w-full bg-bg-surface border border-border rounded-sm pl-10 pr-10 py-2 text-sm font-mono text-text-primary placeholder:text-text-muted focus:border-accent-red focus:outline-none transition-colors"
                />
                <button
                  onClick={() => setShowKey(!showKey)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary transition-colors cursor-pointer"
                  type="button"
                >
                  {showKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
          </div>

          {/* Action buttons */}
          <div className="flex items-center gap-2">
            <Button
              variant="primary"
              size="sm"
              icon={<Check className="h-3.5 w-3.5" />}
              onClick={handleSetKey}
              disabled={!apiKey.trim()}
            >
              Set Key
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<Trash2 className="h-3.5 w-3.5" />}
              onClick={handleClearKey}
              disabled={!api.getToken()}
            >
              Clear Key
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<Plug className="h-3.5 w-3.5" />}
              loading={testingConnection}
              onClick={handleTestConnection}
            >
              Test Connection
            </Button>
          </div>
        </div>
      </Card>

      {/* ---- Workspace Management ---- */}
      <Card
        title="Workspace Management"
        headerActions={
          <Button
            variant="primary"
            size="sm"
            icon={<Plus className="h-3.5 w-3.5" />}
            onClick={() => setCreateModalOpen(true)}
          >
            Create Workspace
          </Button>
        }
      >
        <div className="space-y-4">
          {/* Current workspace */}
          <div className="flex items-center gap-3">
            <span className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary">
              Current:
            </span>
            <Badge variant="success" size="md">{state.workspace}</Badge>
          </div>

          {/* Workspace table */}
          {wsLoading ? (
            <div className="flex items-center justify-center py-8">
              <Spinner size="md" />
            </div>
          ) : (
            <DataTable
              columns={workspaceColumns}
              data={workspaceList}
              idKey="name"
              emptyMessage="No workspaces found."
              className="-mx-4"
            />
          )}
        </div>
      </Card>

      {/* ---- Preferences ---- */}
      <Card title="Preferences">
        <div className="space-y-5">
          {/* UI Font size */}
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Type className="h-4 w-4 text-text-muted" />
              <div>
                <p className="text-sm text-text-primary font-mono">UI Font Size</p>
                <p className="text-xs text-text-muted">Base font size for the interface</p>
              </div>
            </div>
            <FontSizeSelector
              value={fontSize}
              onChange={setFontSize}
              options={['12', '14', '16']}
            />
          </div>

          {/* Terminal Font size */}
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Terminal className="h-4 w-4 text-text-muted" />
              <div>
                <p className="text-sm text-text-primary font-mono">Terminal Font Size</p>
                <p className="text-xs text-text-muted">Font size for the embedded terminal</p>
              </div>
            </div>
            <FontSizeSelector
              value={terminalFontSize}
              onChange={setTerminalFontSize}
              options={['12', '14', '16']}
            />
          </div>

          {/* Theme accent color */}
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Palette className="h-4 w-4 text-text-muted" />
              <div>
                <p className="text-sm text-text-primary font-mono">Accent Color</p>
                <p className="text-xs text-text-muted">Theme accent color for highlights</p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="h-5 w-5 rounded-sm bg-accent-red shadow-[0_0_8px_rgba(255,20,60,0.3)]" />
              <span className="text-xs font-mono text-text-secondary">Red (Default)</span>
            </div>
          </div>
        </div>
      </Card>

      {/* ---- About ---- */}
      <Card title="About">
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-4">
            <div>
              <p className="text-xs font-mono uppercase tracking-wider text-text-muted mb-1">Framework</p>
              <p className="text-sm font-mono text-text-bright font-bold">Winxploit</p>
            </div>
            <div>
              <p className="text-xs font-mono uppercase tracking-wider text-text-muted mb-1">Version</p>
              <p className="text-sm font-mono text-text-bright font-bold">v{state.version}</p>
            </div>
            <div>
              <p className="text-xs font-mono uppercase tracking-wider text-text-muted mb-1">Description</p>
              <p className="text-sm text-text-secondary">Windows Privilege Escalation Framework</p>
            </div>
            <div>
              <p className="text-xs font-mono uppercase tracking-wider text-text-muted mb-1">License</p>
              <p className="text-sm text-text-secondary">MIT</p>
            </div>
          </div>

          <div className="pt-2 border-t border-border">
            <a
              href="https://github.com/hackchive-labs/winxploit"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 text-sm font-mono text-accent-blue hover:text-accent-blue/80 transition-colors"
            >
              <Github className="h-4 w-4" />
              <span>GitHub Repository</span>
              <ExternalLink className="h-3 w-3" />
            </a>
          </div>

          <div className="pt-2">
            <div className="flex items-center gap-2 text-xs text-text-muted">
              <Info className="h-3.5 w-3.5" />
              <span className="font-mono">Maintained by Hackchive Labs</span>
            </div>
          </div>
        </div>
      </Card>

      {/* ---- Create Workspace Modal ---- */}
      <Modal
        isOpen={createModalOpen}
        onClose={() => {
          setCreateModalOpen(false)
          setNewWorkspaceName('')
          setNewWorkspaceDesc('')
          setNewWorkspaceTarget('')
        }}
        title="Create Workspace"
        size="sm"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setCreateModalOpen(false)
                setNewWorkspaceName('')
                setNewWorkspaceDesc('')
                setNewWorkspaceTarget('')
              }}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={handleCreateWorkspace}
              disabled={!newWorkspaceName.trim()}
            >
              Create
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {/* Name */}
          <div className="space-y-1.5">
            <label className="block text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary">
              Workspace Name
            </label>
            <input
              type="text"
              value={newWorkspaceName}
              onChange={(e) => setNewWorkspaceName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && newWorkspaceName.trim()) handleCreateWorkspace()
              }}
              placeholder="e.g. engagement-2026"
              autoFocus
              className="w-full bg-bg-surface border border-border rounded-sm px-3 py-2 text-sm font-mono text-text-primary placeholder:text-text-muted focus:border-accent-red focus:outline-none transition-colors"
            />
          </div>

          {/* Description */}
          <div className="space-y-1.5">
            <label className="block text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary">
              Description
            </label>
            <textarea
              value={newWorkspaceDesc}
              onChange={(e) => setNewWorkspaceDesc(e.target.value)}
              placeholder="Brief description of the engagement or scope..."
              rows={3}
              className="w-full bg-bg-surface border border-border rounded-sm px-3 py-2 text-sm font-mono text-text-primary placeholder:text-text-muted focus:border-accent-red focus:outline-none transition-colors resize-none"
            />
          </div>

          {/* Target Range */}
          <div className="space-y-1.5">
            <label className="block text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary">
              Target Range
            </label>
            <input
              type="text"
              value={newWorkspaceTarget}
              onChange={(e) => setNewWorkspaceTarget(e.target.value)}
              placeholder="e.g., 10.10.10.0/24, 192.168.1.0/24"
              className="w-full bg-bg-surface border border-border rounded-sm px-3 py-2 text-sm font-mono text-text-primary placeholder:text-text-muted focus:border-accent-red focus:outline-none transition-colors"
            />
          </div>

          <p className="text-xs text-text-muted">
            Workspaces isolate hosts, sessions, credentials, and loot.
          </p>
        </div>
      </Modal>

      {/* ---- Delete Workspace Modal ---- */}
      <Modal
        isOpen={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        title="Delete Workspace"
        size="sm"
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setDeleteTarget(null)}>
              Cancel
            </Button>
            <Button variant="danger" size="sm" onClick={handleDeleteWorkspace}>
              Delete
            </Button>
          </>
        }
      >
        <p className="text-sm text-text-primary">
          Are you sure you want to delete workspace{' '}
          <strong className="text-text-bright">"{deleteTarget?.name}"</strong>?
          All associated data will be permanently removed.
        </p>
      </Modal>
    </div>
  )
}
