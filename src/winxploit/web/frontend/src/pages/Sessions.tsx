import { useState, useCallback, useMemo, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  RefreshCw,
  Terminal,
  Play,
  Plus,
  Trash2,
  X,
  Clock,
  Server,
  User,
  Shield,
  Cpu,
} from 'lucide-react'
import api, { APIError, type SessionData } from '@/api/client'
import { useApp } from '@/context/AppContext'
import useApi from '@/hooks/useApi'
import useWebSocket from '@/hooks/useWebSocket'
import { Button, Badge, Card, DataTable, Modal, Spinner } from '@/components/ui'
import type { Column } from '@/components/ui'
import SessionBadge from '@/components/shared/SessionBadge'

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

type StatusFilter = 'all' | 'active' | 'dead'

type SessionRow = SessionData & Record<string, unknown>

interface CreateSessionForm {
  host: string
  protocol: string
  username: string
  password: string
  domain: string
  port: string
  ssl: boolean
  sslVerify: boolean
}

const EMPTY_FORM: CreateSessionForm = {
  host: '',
  protocol: 'smb',
  username: '',
  password: '',
  domain: '',
  port: '',
  ssl: false,
  sslVerify: false,
}

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

function relativeTime(dateStr: string | undefined): string {
  if (!dateStr) return '--'
  const now = Date.now()
  const then = new Date(dateStr).getTime()
  if (isNaN(then)) return '--'
  const diffSec = Math.floor((now - then) / 1000)
  if (diffSec < 60) return `${diffSec}s ago`
  const diffMin = Math.floor(diffSec / 60)
  if (diffMin < 60) return `${diffMin}m ago`
  const diffHr = Math.floor(diffMin / 60)
  if (diffHr < 24) return `${diffHr}h ago`
  const diffDay = Math.floor(diffHr / 24)
  return `${diffDay}d ago`
}

/* ------------------------------------------------------------------ */
/*  Table columns                                                      */
/* ------------------------------------------------------------------ */

/** Clean transport string from Python enum like "TransportProtocol.WINRM" → "WINRM" */
function cleanTransport(raw: string | undefined): string {
  if (!raw) return '--'
  const s = String(raw)
  const dot = s.lastIndexOf('.')
  return dot >= 0 ? s.slice(dot + 1) : s
}

const columns: Column<SessionRow>[] = [
  {
    key: 'id',
    label: 'ID',
    sortable: true,
    render: (v) => (
      <span className="font-mono text-accent-red">{String(v ?? '')}</span>
    ),
  },
  {
    key: 'hostname',
    label: 'Host',
    sortable: true,
    render: (_, row) => (
      <span className="text-text-bright">{String(row.hostname || row.host || '--')}</span>
    ),
  },
  {
    key: 'username',
    label: 'User',
    sortable: true,
    render: (_, row) => (
      <span className="text-text-primary">{String(row.username || row.user_context || '--')}</span>
    ),
  },
  {
    key: 'transport',
    label: 'Transport',
    sortable: true,
    render: (_, row) => (
      <Badge variant="info" size="sm">
        {cleanTransport(row.transport || row.type)}
      </Badge>
    ),
  },
  {
    key: 'status',
    label: 'Status',
    sortable: true,
    render: (v) => <SessionBadge status={String(v ?? 'unknown')} />,
  },
  {
    key: 'os',
    label: 'OS',
    sortable: true,
    render: (v) => <span className="text-text-secondary">{String(v ?? '--')}</span>,
  },
  {
    key: 'last_seen',
    label: 'Last Seen',
    sortable: true,
    render: (_, row) => (
      <span className="text-text-muted">
        {relativeTime((row.last_seen || row.last_active || row.created_at) as string | undefined)}
      </span>
    ),
  },
]

/* ------------------------------------------------------------------ */
/*  Detail drawer field                                                */
/* ------------------------------------------------------------------ */

interface DetailFieldProps {
  icon: React.ReactNode
  label: string
  value: React.ReactNode
}

function DetailField({ icon, label, value }: DetailFieldProps) {
  return (
    <div className="flex items-start gap-3 py-2">
      <span className="text-text-muted shrink-0 mt-0.5">{icon}</span>
      <div className="min-w-0">
        <p className="text-[0.625rem] font-mono uppercase tracking-wider text-text-muted">
          {label}
        </p>
        <p className="text-sm text-text-primary truncate">{value}</p>
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/*  Form field components                                              */
/* ------------------------------------------------------------------ */

interface FormFieldProps {
  label: string
  value: string
  onChange: (value: string) => void
  placeholder?: string
  required?: boolean
  type?: string
}

function FormField({ label, value, onChange, placeholder, required, type = 'text' }: FormFieldProps) {
  return (
    <div>
      <label className="block text-[0.625rem] font-mono uppercase tracking-wider text-text-muted mb-1.5">
        {label}
        {required && <span className="text-accent-red ml-0.5">*</span>}
      </label>
      <input
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        required={required}
        className="w-full bg-bg-primary border border-border rounded-sm px-3 py-2 text-sm font-mono text-text-primary placeholder:text-text-muted outline-none focus:border-accent-red transition-colors"
      />
    </div>
  )
}

interface SelectFieldProps {
  label: string
  value: string
  onChange: (value: string) => void
  options: { label: string; value: string }[]
  required?: boolean
}

function SelectField({ label, value, onChange, options, required }: SelectFieldProps) {
  return (
    <div>
      <label className="block text-[0.625rem] font-mono uppercase tracking-wider text-text-muted mb-1.5">
        {label}
        {required && <span className="text-accent-red ml-0.5">*</span>}
      </label>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        required={required}
        className="w-full bg-bg-primary border border-border rounded-sm px-3 py-2 text-sm font-mono text-text-primary outline-none focus:border-accent-red transition-colors cursor-pointer"
      >
        {options.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/*  Sessions page                                                      */
/* ------------------------------------------------------------------ */

export default function Sessions() {
  const { state, notify, refreshSessions } = useApp()
  const navigate = useNavigate()

  const { data: sessions, loading, refetch } = useApi<SessionData[]>(
    () => api.getSessions(),
    [],
  )

  const [filter, setFilter] = useState<StatusFilter>('all')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [killModalOpen, setKillModalOpen] = useState(false)
  const [inlineCmd, setInlineCmd] = useState('')
  const [cmdResult, setCmdResult] = useState<string | null>(null)
  const [executing, setExecuting] = useState(false)

  /* ---- Create session modal state ---- */
  const [createModalOpen, setCreateModalOpen] = useState(false)
  const [createForm, setCreateForm] = useState<CreateSessionForm>(EMPTY_FORM)
  const [createSubmitting, setCreateSubmitting] = useState(false)
  const [createError, setCreateError] = useState<string | null>(null)

  /* ---- Real-time refresh ---- */
  useWebSocket('session_opened', () => {
    refetch()
    refreshSessions()
  })
  useWebSocket('session_closed', () => {
    refetch()
    refreshSessions()
  })

  /* ---- Filtered data ---- */
  const allSessions = (sessions ?? state.sessions) as SessionRow[]

  const filteredSessions = useMemo(() => {
    if (filter === 'all') return allSessions
    return allSessions.filter((s) => {
      const st = (s.status ?? '').toString().toLowerCase()
      if (filter === 'active') return st === 'active'
      return st === 'dead' || st === 'closed'
    })
  }, [allSessions, filter])

  const selected = allSessions.find((s) => String(s.id) === String(selectedId)) ?? null

  /* ---- Actions ---- */
  const handleKill = useCallback(async () => {
    if (!selectedId) return
    try {
      await api.killSession(selectedId)
      notify('success', 'Session Killed', `Session ${String(selectedId)} terminated.`)
      setSelectedId(null)
      setKillModalOpen(false)
      refetch()
      refreshSessions()
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to kill session'
      notify('error', 'Kill Failed', msg)
    }
  }, [selectedId, notify, refetch, refreshSessions])

  const handleInlineExecute = useCallback(async () => {
    if (!selectedId || !inlineCmd.trim()) return
    setExecuting(true)
    setCmdResult(null)
    try {
      const result = await api.executeCommand(selectedId, inlineCmd)
      const output = [result.stdout, result.stderr].filter(Boolean).join('\n')
      setCmdResult(output || '(no output)')
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Execution failed'
      setCmdResult(`ERROR: ${msg}`)
    } finally {
      setExecuting(false)
    }
  }, [selectedId, inlineCmd])

  /* ---- Create session ---- */
  const handleCreateSession = useCallback(
    async (e: FormEvent) => {
      e.preventDefault()
      if (!createForm.host.trim() || !createForm.username.trim() || !createForm.password.trim()) return

      setCreateSubmitting(true)
      setCreateError(null)
      try {
        const payload: Record<string, unknown> = {
          host: createForm.host.trim(),
          protocol: createForm.protocol,
          username: createForm.username.trim(),
          password: createForm.password,
          domain: createForm.domain.trim() || undefined,
          ssl: createForm.ssl,
          ssl_verify: createForm.sslVerify,
        }
        if (createForm.port.trim()) {
          const portNum = parseInt(createForm.port.trim(), 10)
          if (!isNaN(portNum) && portNum > 0 && portNum <= 65535) {
            payload.port = portNum
          }
        }

        await api.createSession(payload)
        notify('success', 'Session Created', `Session to ${createForm.host} established.`)
        setCreateForm(EMPTY_FORM)
        setCreateError(null)
        setCreateModalOpen(false)
        refetch()
        refreshSessions()
      } catch (err: unknown) {
        const msg = err instanceof APIError ? err.detail : err instanceof Error ? err.message : 'Failed to create session'
        setCreateError(msg)
      } finally {
        setCreateSubmitting(false)
      }
    },
    [createForm, notify, refetch, refreshSessions],
  )

  const updateCreateField = useCallback(
    (field: keyof CreateSessionForm, value: string) => {
      setCreateForm((prev) => {
        if (field === 'ssl' || field === 'sslVerify') {
          return { ...prev, [field]: value === 'true' }
        }
        return { ...prev, [field]: value }
      })
    },
    [],
  )

  const filterButtons: { label: string; value: StatusFilter }[] = [
    { label: 'All', value: 'all' },
    { label: 'Active', value: 'active' },
    { label: 'Dead', value: 'dead' },
  ]

  const protocolOptions = [
    { label: 'SMB', value: 'smb' },
    { label: 'WinRM', value: 'winrm' },
    { label: 'WMI', value: 'wmi' },
    { label: 'SSH', value: 'ssh' },
  ]

  return (
    <div className="page-enter flex h-full overflow-hidden">
      {/* ---- Main content ---- */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-border shrink-0">
          <div className="flex items-center gap-3">
            <h1 className="text-lg font-mono font-bold uppercase tracking-wider text-text-bright">
              Sessions
            </h1>
            <Badge variant="default" size="md">
              {allSessions.length}
            </Badge>
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw />}
              onClick={() => refetch()}
              loading={loading}
            >
              Refresh
            </Button>
            <Button
              variant="primary"
              size="sm"
              icon={<Plus />}
              onClick={() => setCreateModalOpen(true)}
            >
              New Session
            </Button>
          </div>
        </div>

        {/* Filter bar */}
        <div className="flex items-center gap-2 px-6 py-3 border-b border-border shrink-0">
          {filterButtons.map((fb) => (
            <button
              key={fb.value}
              onClick={() => setFilter(fb.value)}
              className={`px-3 py-1 text-xs font-mono uppercase tracking-wider rounded-sm transition-colors cursor-pointer ${
                filter === fb.value
                  ? 'bg-accent-red/15 text-accent-red'
                  : 'text-text-muted hover:text-text-secondary hover:bg-bg-hover'
              }`}
            >
              {fb.label}
            </button>
          ))}
          <span className="text-xs text-text-muted ml-auto font-mono">
            {filteredSessions.length} session{filteredSessions.length !== 1 ? 's' : ''}
          </span>
        </div>

        {/* Table */}
        <div className="flex-1 overflow-auto">
          {loading && !sessions ? (
            <div className="flex items-center justify-center h-full gap-3">
              <Spinner size="md" />
              <span className="text-text-muted text-sm font-mono">Loading sessions...</span>
            </div>
          ) : (
            <DataTable
              columns={columns}
              data={filteredSessions}
              onRowClick={(row) => setSelectedId(String(row.id) === String(selectedId) ? null : String(row.id))}
              selectedId={selectedId ?? undefined}
              emptyMessage="No sessions match the current filter."
            />
          )}
        </div>
      </div>

      {/* ---- Detail drawer ---- */}
      {selected && (
        <div className="w-80 shrink-0 border-l border-border bg-bg-secondary flex flex-col overflow-hidden">
          {/* Drawer header */}
          <div className="flex items-center justify-between px-4 py-3 border-b border-border">
            <h2 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary">
              Session Details
            </h2>
            <button
              onClick={() => setSelectedId(null)}
              className="text-text-muted hover:text-text-primary transition-colors cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Drawer body */}
          <div className="flex-1 overflow-y-auto px-4 py-3 space-y-1">
            <DetailField
              icon={<Shield className="h-3.5 w-3.5" />}
              label="Session ID"
              value={<span className="font-mono text-accent-red">{String(selected.id)}</span>}
            />
            <DetailField
              icon={<Server className="h-3.5 w-3.5" />}
              label="Host"
              value={selected.hostname || selected.host || '--'}
            />
            <DetailField
              icon={<User className="h-3.5 w-3.5" />}
              label="Username"
              value={selected.username || selected.user_context || '--'}
            />
            <DetailField
              icon={<Cpu className="h-3.5 w-3.5" />}
              label="OS / Arch"
              value={`${selected.os ?? '--'} ${selected.arch ?? ''}`}
            />
            <DetailField
              icon={<Terminal className="h-3.5 w-3.5" />}
              label="Transport"
              value={cleanTransport(selected.transport || selected.type)}
            />
            <DetailField
              icon={<Clock className="h-3.5 w-3.5" />}
              label="Last Seen"
              value={relativeTime(selected.last_seen || selected.last_active || selected.created_at)}
            />
            {selected.integrity_level && (
              <DetailField
                icon={<Shield className="h-3.5 w-3.5" />}
                label="Integrity Level"
                value={selected.integrity_level}
              />
            )}
            <div className="py-1">
              <SessionBadge status={selected.status ?? 'unknown'} />
            </div>
          </div>

          {/* Inline command */}
          <div className="px-4 py-3 border-t border-border space-y-2">
            <p className="text-[0.625rem] font-mono uppercase tracking-wider text-text-muted">
              Execute Command
            </p>
            <div className="flex gap-1">
              <input
                value={inlineCmd}
                onChange={(e) => setInlineCmd(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') handleInlineExecute()
                }}
                placeholder="whoami"
                className="flex-1 bg-bg-primary border border-border rounded-sm px-2 py-1.5 text-xs font-mono text-text-primary placeholder:text-text-muted outline-none focus:border-accent-red transition-colors"
              />
              <Button
                size="sm"
                variant="primary"
                icon={<Play />}
                onClick={handleInlineExecute}
                loading={executing}
              />
            </div>
            {cmdResult && (
              <pre className="bg-bg-primary border border-border rounded-sm p-2 text-[0.6875rem] font-mono text-text-secondary max-h-32 overflow-auto whitespace-pre-wrap">
                {cmdResult}
              </pre>
            )}
          </div>

          {/* Actions */}
          <div className="px-4 py-3 border-t border-border flex flex-col gap-2">
            <Button
              variant="secondary"
              size="sm"
              icon={<Terminal />}
              className="w-full justify-start"
              onClick={() => navigate('/console')}
            >
              Interact
            </Button>
            <Button
              variant="danger"
              size="sm"
              icon={<Trash2 />}
              className="w-full justify-start"
              onClick={() => setKillModalOpen(true)}
            >
              Kill Session
            </Button>
          </div>
        </div>
      )}

      {/* ---- Kill confirmation modal ---- */}
      <Modal
        isOpen={killModalOpen}
        onClose={() => setKillModalOpen(false)}
        title="Kill Session"
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setKillModalOpen(false)}>
              Cancel
            </Button>
            <Button variant="danger" size="sm" icon={<Trash2 />} onClick={handleKill}>
              Kill
            </Button>
          </>
        }
      >
        <p className="text-sm text-text-secondary">
          Are you sure you want to kill session{' '}
          <span className="font-mono text-accent-red">
            {String(selectedId ?? '')}
          </span>
          ? This action cannot be undone.
        </p>
      </Modal>

      {/* ---- Create Session modal ---- */}
      <Modal
        isOpen={createModalOpen}
        onClose={() => {
          setCreateModalOpen(false)
          setCreateForm(EMPTY_FORM)
          setCreateError(null)
        }}
        title="New Session"
        size="md"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setCreateModalOpen(false)
                setCreateForm(EMPTY_FORM)
                setCreateError(null)
              }}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => { void handleCreateSession({ preventDefault: () => {} } as FormEvent) }}
              loading={createSubmitting}
              disabled={!createForm.host.trim() || !createForm.username.trim() || !createForm.password.trim()}
            >
              Connect
            </Button>
          </>
        }
      >
        <form onSubmit={handleCreateSession} className="space-y-4">
          {createError && (
            <div className="bg-accent-red/10 border border-accent-red/30 rounded-sm px-3 py-2 text-xs font-mono text-accent-red">
              {createError}
            </div>
          )}
          <FormField
            label="Host"
            required
            value={createForm.host}
            onChange={(v) => updateCreateField('host', v)}
            placeholder="10.10.10.1"
          />
          <SelectField
            label="Protocol"
            required
            value={createForm.protocol}
            onChange={(v) => updateCreateField('protocol', v)}
            options={protocolOptions}
          />
          <FormField
            label="Username"
            required
            value={createForm.username}
            onChange={(v) => updateCreateField('username', v)}
            placeholder="Administrator"
          />
          <FormField
            label="Password"
            required
            type="password"
            value={createForm.password}
            onChange={(v) => updateCreateField('password', v)}
            placeholder="********"
          />
          <FormField
            label="Domain"
            value={createForm.domain}
            onChange={(v) => updateCreateField('domain', v)}
            placeholder="Optional — leave empty for local auth"
          />
          <span className="text-[0.5625rem] text-text-muted -mt-3">
            Only set if target is domain-joined and requires DOMAIN\user format
          </span>
          <FormField
            label="Port"
            type="number"
            value={createForm.port}
            onChange={(v) => updateCreateField('port', v)}
            placeholder="Default for protocol"
          />
          <span className="text-[0.5625rem] text-text-muted -mt-3">
            WinRM: 5985 (HTTP) / 5986 (HTTPS) &middot; SMB: 445 &middot; WMI: 135 &middot; SSH: 22
          </span>
          <div className="flex items-center gap-4">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={createForm.ssl}
                onChange={(e) => updateCreateField('ssl', String(e.target.checked))}
                className="accent-accent-red h-3.5 w-3.5"
              />
              <span className="text-xs font-mono text-text-secondary">SSL/TLS</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={createForm.sslVerify}
                onChange={(e) => updateCreateField('sslVerify', String(e.target.checked))}
                className="accent-accent-red h-3.5 w-3.5"
              />
              <span className="text-xs font-mono text-text-secondary">Verify Certificate</span>
            </label>
          </div>
        </form>
      </Modal>
    </div>
  )
}
