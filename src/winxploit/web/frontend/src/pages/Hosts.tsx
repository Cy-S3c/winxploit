import { useState, useCallback, useMemo, type FormEvent } from 'react'
import {
  Plus,
  RefreshCw,
  Search,
  X,
  Globe,
  Cpu,
  Server,
  Network,
  Clock,
  MonitorSmartphone,
} from 'lucide-react'
import api, { type HostData, type ServiceData } from '@/api/client'
import { useApp } from '@/context/AppContext'
import useApi from '@/hooks/useApi'
import { Button, Badge, Card, DataTable, Modal, Spinner, StatusIndicator } from '@/components/ui'
import type { Column } from '@/components/ui'

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

type HostRow = HostData & Record<string, unknown>

interface AddHostForm {
  ip: string
  hostname: string
  os: string
  arch: string
  domain: string
}

const EMPTY_FORM: AddHostForm = {
  ip: '',
  hostname: '',
  os: '',
  arch: '',
  domain: '',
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

function osIcon(os: string | undefined): string {
  if (!os) return '\u{1F5A5}'  // desktop monitor
  const lower = os.toLowerCase()
  if (lower.includes('windows')) return '\u{1FA9F}'  // window
  if (lower.includes('linux')) return '\u{1F427}'    // penguin
  if (lower.includes('mac') || lower.includes('darwin')) return '\u{1F34E}' // apple
  return '\u{1F5A5}'
}

function hostStatusToIndicator(status: string | undefined): 'connected' | 'disconnected' | 'warning' | 'unknown' {
  const s = (status ?? '').toLowerCase()
  if (s === 'up' || s === 'alive' || s === 'active') return 'connected'
  if (s === 'down' || s === 'dead') return 'disconnected'
  if (s === 'unknown') return 'unknown'
  return 'warning'
}

/* ------------------------------------------------------------------ */
/*  Table columns                                                      */
/* ------------------------------------------------------------------ */

const hostColumns: Column<HostRow>[] = [
  {
    key: 'ip',
    label: 'IP',
    sortable: true,
    render: (v) => (
      <span className="font-mono text-accent-green">{String(v ?? '--')}</span>
    ),
  },
  {
    key: 'hostname',
    label: 'Hostname',
    sortable: true,
    render: (v) => <span className="text-text-bright">{String(v ?? '--')}</span>,
  },
  {
    key: 'os',
    label: 'OS',
    sortable: true,
    render: (v) => (
      <span className="text-text-secondary">
        <span className="mr-1.5">{osIcon(v as string | undefined)}</span>
        {String(v ?? '--')}
      </span>
    ),
  },
  {
    key: 'arch',
    label: 'Arch',
    sortable: true,
    render: (v) => <span className="text-text-muted">{String(v ?? '--')}</span>,
  },
  {
    key: 'domain',
    label: 'Domain',
    sortable: true,
    render: (v) => (
      <span className="text-text-secondary">{String(v ?? '--')}</span>
    ),
  },
  {
    key: 'status',
    label: 'Status',
    sortable: true,
    render: (v) => (
      <StatusIndicator
        status={hostStatusToIndicator(v as string | undefined)}
        label={String(v ?? 'unknown').toUpperCase()}
      />
    ),
  },
  {
    key: 'services',
    label: 'Services',
    render: (v) => {
      const services = v as ServiceData[] | undefined
      const count = Array.isArray(services) ? services.length : 0
      return (
        <Badge variant={count > 0 ? 'info' : 'default'} size="sm">
          {count}
        </Badge>
      )
    },
  },
  {
    key: 'created_at',
    label: 'Created',
    sortable: true,
    render: (v) => (
      <span className="text-text-muted">{relativeTime(v as string | undefined)}</span>
    ),
  },
]

/* ------------------------------------------------------------------ */
/*  Service table columns                                              */
/* ------------------------------------------------------------------ */

type ServiceRow = ServiceData & Record<string, unknown>

const serviceColumns: Column<ServiceRow>[] = [
  {
    key: 'name',
    label: 'Service',
    sortable: true,
    render: (v) => <span className="text-text-bright">{String(v ?? '--')}</span>,
  },
  {
    key: 'port',
    label: 'Port',
    sortable: true,
    render: (v) => <span className="font-mono text-accent-amber">{String(v ?? '--')}</span>,
  },
  {
    key: 'state',
    label: 'State',
    sortable: true,
    render: (v) => {
      const st = String(v ?? 'unknown').toLowerCase()
      return (
        <Badge variant={st === 'open' ? 'success' : st === 'closed' ? 'danger' : 'default'} size="sm">
          {st.toUpperCase()}
        </Badge>
      )
    },
  },
  {
    key: 'version',
    label: 'Version',
    render: (v) => <span className="text-text-muted">{String(v ?? '--')}</span>,
  },
]

/* ------------------------------------------------------------------ */
/*  Detail field                                                       */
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
/*  Hosts page                                                         */
/* ------------------------------------------------------------------ */

export default function Hosts() {
  const { notify } = useApp()

  const { data: hosts, loading, refetch } = useApi<HostData[]>(
    () => api.getHosts(),
    [],
  )

  const [searchQuery, setSearchQuery] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [addModalOpen, setAddModalOpen] = useState(false)
  const [form, setForm] = useState<AddHostForm>(EMPTY_FORM)
  const [submitting, setSubmitting] = useState(false)

  const allHosts = (hosts ?? []) as HostRow[]

  /* ---- Filtering ---- */
  const filteredHosts = useMemo(() => {
    if (!searchQuery.trim()) return allHosts
    const q = searchQuery.toLowerCase()
    return allHosts.filter(
      (h) =>
        h.ip.toLowerCase().includes(q) ||
        (h.hostname ?? '').toLowerCase().includes(q),
    )
  }, [allHosts, searchQuery])

  const selected = allHosts.find((h) => h.id === selectedId) ?? null
  const selectedServices = (selected?.services ?? []) as ServiceRow[]

  /* ---- Add host ---- */
  const handleAddHost = useCallback(
    async (e: FormEvent) => {
      e.preventDefault()
      if (!form.ip.trim()) return

      setSubmitting(true)
      try {
        const payload: Record<string, unknown> = { ip: form.ip.trim() }
        if (form.hostname.trim()) payload.hostname = form.hostname.trim()
        if (form.os.trim()) payload.os = form.os.trim()
        if (form.arch.trim()) payload.arch = form.arch.trim()
        if (form.domain.trim()) payload.domain = form.domain.trim()

        await api.createHost(payload)
        notify('success', 'Host Added', `Host ${form.ip} created successfully.`)
        setForm(EMPTY_FORM)
        setAddModalOpen(false)
        refetch()
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Failed to add host'
        notify('error', 'Add Host Failed', msg)
      } finally {
        setSubmitting(false)
      }
    },
    [form, notify, refetch],
  )

  const updateField = useCallback(
    (field: keyof AddHostForm, value: string) => {
      setForm((prev) => ({ ...prev, [field]: value }))
    },
    [],
  )

  return (
    <div className="page-enter flex h-full overflow-hidden">
      {/* ---- Main content ---- */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-border shrink-0">
          <div className="flex items-center gap-3">
            <h1 className="text-lg font-mono font-bold uppercase tracking-wider text-text-bright">
              Hosts
            </h1>
            <Badge variant="default" size="md">
              {allHosts.length}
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
              onClick={() => setAddModalOpen(true)}
            >
              Add Host
            </Button>
          </div>
        </div>

        {/* Search bar */}
        <div className="px-6 py-3 border-b border-border shrink-0">
          <div className="relative max-w-sm">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-text-muted" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search by IP or hostname..."
              className="w-full bg-bg-primary border border-border rounded-sm pl-8 pr-3 py-1.5 text-xs font-mono text-text-primary placeholder:text-text-muted outline-none focus:border-accent-red transition-colors"
            />
            {searchQuery && (
              <button
                onClick={() => setSearchQuery('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary cursor-pointer"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </div>
        </div>

        {/* Table */}
        <div className="flex-1 overflow-auto">
          {loading && !hosts ? (
            <div className="flex items-center justify-center h-full gap-3">
              <Spinner size="md" />
              <span className="text-text-muted text-sm font-mono">Loading hosts...</span>
            </div>
          ) : (
            <DataTable
              columns={hostColumns}
              data={filteredHosts}
              onRowClick={(row) => setSelectedId(row.id === selectedId ? null : row.id)}
              selectedId={selectedId ?? undefined}
              emptyMessage={
                searchQuery
                  ? 'No hosts match your search.'
                  : 'No hosts discovered yet.'
              }
            />
          )}
        </div>
      </div>

      {/* ---- Detail drawer ---- */}
      {selected && (
        <div className="w-96 shrink-0 border-l border-border bg-bg-secondary flex flex-col overflow-hidden">
          {/* Drawer header */}
          <div className="flex items-center justify-between px-4 py-3 border-b border-border">
            <h2 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary">
              Host Details
            </h2>
            <button
              onClick={() => setSelectedId(null)}
              className="text-text-muted hover:text-text-primary transition-colors cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Drawer body */}
          <div className="flex-1 overflow-y-auto px-4 py-3">
            <div className="space-y-1">
              <DetailField
                icon={<Network className="h-3.5 w-3.5" />}
                label="IP Address"
                value={<span className="font-mono text-accent-green">{selected.ip}</span>}
              />
              <DetailField
                icon={<Globe className="h-3.5 w-3.5" />}
                label="Hostname"
                value={selected.hostname ?? '--'}
              />
              <DetailField
                icon={<MonitorSmartphone className="h-3.5 w-3.5" />}
                label="Operating System"
                value={
                  <span>
                    {osIcon(selected.os)} {selected.os ?? '--'}
                  </span>
                }
              />
              <DetailField
                icon={<Cpu className="h-3.5 w-3.5" />}
                label="Architecture"
                value={selected.arch ?? '--'}
              />
              <DetailField
                icon={<Server className="h-3.5 w-3.5" />}
                label="Domain"
                value={selected.domain ?? '--'}
              />
              <DetailField
                icon={<Clock className="h-3.5 w-3.5" />}
                label="Created"
                value={relativeTime(selected.created_at)}
              />
              <div className="py-1">
                <StatusIndicator
                  status={hostStatusToIndicator(selected.status)}
                  label={String(selected.status ?? 'unknown').toUpperCase()}
                  size="md"
                />
              </div>
            </div>

            {/* Services */}
            <div className="mt-4">
              <Card
                title={
                  <span className="flex items-center gap-2">
                    Services
                    <Badge variant="info" size="sm">
                      {selectedServices.length}
                    </Badge>
                  </span>
                }
                noPadding
              >
                <DataTable
                  columns={serviceColumns}
                  data={selectedServices}
                  emptyMessage="No services discovered."
                />
              </Card>
            </div>
          </div>
        </div>
      )}

      {/* ---- Add Host modal ---- */}
      <Modal
        isOpen={addModalOpen}
        onClose={() => {
          setAddModalOpen(false)
          setForm(EMPTY_FORM)
        }}
        title="Add Host"
        size="md"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setAddModalOpen(false)
                setForm(EMPTY_FORM)
              }}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => { void handleAddHost({ preventDefault: () => {} } as FormEvent) }}
              loading={submitting}
              disabled={!form.ip.trim()}
            >
              Add Host
            </Button>
          </>
        }
      >
        <form onSubmit={handleAddHost} className="space-y-4">
          <FormField
            label="IP Address"
            required
            value={form.ip}
            onChange={(v) => updateField('ip', v)}
            placeholder="10.10.10.1"
          />
          <FormField
            label="Hostname"
            value={form.hostname}
            onChange={(v) => updateField('hostname', v)}
            placeholder="dc01.corp.local"
          />
          <FormField
            label="Operating System"
            value={form.os}
            onChange={(v) => updateField('os', v)}
            placeholder="Windows Server 2019"
          />
          <FormField
            label="Architecture"
            value={form.arch}
            onChange={(v) => updateField('arch', v)}
            placeholder="x64"
          />
          <FormField
            label="Domain"
            value={form.domain}
            onChange={(v) => updateField('domain', v)}
            placeholder="corp.local"
          />
        </form>
      </Modal>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/*  Form field                                                         */
/* ------------------------------------------------------------------ */

interface FormFieldProps {
  label: string
  value: string
  onChange: (value: string) => void
  placeholder?: string
  required?: boolean
}

function FormField({ label, value, onChange, placeholder, required }: FormFieldProps) {
  return (
    <div>
      <label className="block text-[0.625rem] font-mono uppercase tracking-wider text-text-muted mb-1.5">
        {label}
        {required && <span className="text-accent-red ml-0.5">*</span>}
      </label>
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        required={required}
        className="w-full bg-bg-primary border border-border rounded-sm px-3 py-2 text-sm font-mono text-text-primary placeholder:text-text-muted outline-none focus:border-accent-red transition-colors"
      />
    </div>
  )
}
