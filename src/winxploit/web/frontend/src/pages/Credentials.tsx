import { useState, useMemo, useCallback } from 'react'
import {
  KeyRound,
  Plus,
  Download,
  ChevronDown,
  Eye,
  EyeOff,
  Trash2,
  CheckCircle2,
  XCircle,
} from 'lucide-react'
import api, { type CredentialData } from '@/api/client'
import { useApp } from '@/context/AppContext'
import useApi from '@/hooks/useApi'
import { Button, Badge, DataTable, Modal, Spinner } from '@/components/ui'
import type { Column } from '@/components/ui'

const CREDENTIAL_TYPES = [
  'All',
  'Password',
  'NTLM',
  'Kerberos',
  'AES',
  'Certificate',
  'SSH Key',
] as const

type CredType = (typeof CREDENTIAL_TYPES)[number]

const TYPE_BADGE_VARIANT: Record<string, 'default' | 'success' | 'warning' | 'danger' | 'info'> = {
  password: 'warning',
  ntlm: 'danger',
  kerberos: 'info',
  aes: 'info',
  certificate: 'success',
  'ssh key': 'success',
}

function typeBadgeVariant(type: string): 'default' | 'success' | 'warning' | 'danger' | 'info' {
  return TYPE_BADGE_VARIANT[type.toLowerCase()] ?? 'default'
}

function formatDate(dateStr?: string): string {
  if (!dateStr) return '--'
  try {
    return new Date(dateStr).toLocaleString('en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    })
  } catch {
    return dateStr
  }
}

function downloadBlob(content: string, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

interface NewCredentialForm {
  username: string
  domain: string
  type: string
  secret: string
  source: string
  host: string
}

const EMPTY_FORM: NewCredentialForm = {
  username: '',
  domain: '',
  type: 'Password',
  secret: '',
  source: '',
  host: '',
}

export default function Credentials() {
  const { notify } = useApp()
  const [activeType, setActiveType] = useState<CredType>('All')
  const [revealedIds, setRevealedIds] = useState<Set<string>>(new Set())
  const [selectedCred, setSelectedCred] = useState<CredentialData | null>(null)
  const [addModalOpen, setAddModalOpen] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)
  const [deleteConfirm, setDeleteConfirm] = useState<string | null>(null)
  const [formData, setFormData] = useState<NewCredentialForm>(EMPTY_FORM)
  const [submitting, setSubmitting] = useState(false)

  const { data: credentials, loading, error, refetch } = useApi<CredentialData[]>(
    (signal) => api.getCredentials() as Promise<CredentialData[]>,
    [],
  )

  const filteredCredentials = useMemo(() => {
    if (!credentials) return []
    if (activeType === 'All') return credentials
    return credentials.filter(
      (c) => c.type.toLowerCase() === activeType.toLowerCase(),
    )
  }, [credentials, activeType])

  const toggleReveal = useCallback((id: string) => {
    setRevealedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) {
        next.delete(id)
      } else {
        next.add(id)
      }
      return next
    })
  }, [])

  const handleExportJSON = useCallback(() => {
    if (!filteredCredentials.length) return
    const json = JSON.stringify(filteredCredentials, null, 2)
    downloadBlob(json, 'credentials.json', 'application/json')
    setExportOpen(false)
    notify('success', 'Exported', 'Credentials exported as JSON.')
  }, [filteredCredentials, notify])

  const handleExportCSV = useCallback(() => {
    if (!filteredCredentials.length) return
    const headers = ['id', 'username', 'domain', 'type', 'secret', 'source', 'host', 'verified', 'created_at']
    const rows = filteredCredentials.map((c) =>
      headers.map((h) => {
        const val = c[h as keyof CredentialData]
        return val !== undefined && val !== null ? `"${String(val).replace(/"/g, '""')}"` : ''
      }).join(','),
    )
    const csv = [headers.join(','), ...rows].join('\n')
    downloadBlob(csv, 'credentials.csv', 'text/csv')
    setExportOpen(false)
    notify('success', 'Exported', 'Credentials exported as CSV.')
  }, [filteredCredentials, notify])

  const handleAddCredential = useCallback(async () => {
    if (!formData.username.trim() || !formData.secret.trim()) {
      notify('warning', 'Validation', 'Username and Secret are required.')
      return
    }
    setSubmitting(true)
    try {
      await api.createCredential({
        username: formData.username,
        domain: formData.domain || undefined,
        type: formData.type,
        secret: formData.secret,
        source: formData.source || undefined,
        host: formData.host || undefined,
      })
      notify('success', 'Created', `Credential for ${formData.username} added.`)
      setAddModalOpen(false)
      setFormData(EMPTY_FORM)
      await refetch()
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to create credential'
      notify('error', 'Error', msg)
    } finally {
      setSubmitting(false)
    }
  }, [formData, notify, refetch])

  const handleDelete = useCallback(async (id: string) => {
    try {
      await api.deleteCredential(id)
      notify('success', 'Deleted', 'Credential removed.')
      setDeleteConfirm(null)
      setSelectedCred(null)
      await refetch()
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to delete credential'
      notify('error', 'Error', msg)
    }
  }, [notify, refetch])

  const columns: Column<CredentialData>[] = useMemo(
    () => [
      {
        key: 'id',
        label: 'ID',
        sortable: true,
        render: (val) => (
          <span className="font-mono text-text-muted">{String(val ?? '').slice(0, 8)}</span>
        ),
      },
      { key: 'username', label: 'Username', sortable: true },
      {
        key: 'domain',
        label: 'Domain',
        sortable: true,
        render: (val) => (
          <span className="text-text-secondary">{val ? String(val) : '--'}</span>
        ),
      },
      {
        key: 'type',
        label: 'Type',
        sortable: true,
        render: (val) => (
          <Badge variant={typeBadgeVariant(String(val ?? ''))} size="sm">
            {String(val ?? 'unknown').toUpperCase()}
          </Badge>
        ),
      },
      {
        key: 'secret',
        label: 'Secret',
        render: (_val, row) => {
          const isRevealed = revealedIds.has(row.id)
          return (
            <button
              onClick={(e) => {
                e.stopPropagation()
                toggleReveal(row.id)
              }}
              className="flex items-center gap-2 text-text-secondary hover:text-text-primary transition-colors font-mono cursor-pointer"
            >
              <span className="max-w-[160px] overflow-hidden text-ellipsis">
                {isRevealed ? (row.secret ?? '--') : '\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022'}
              </span>
              {isRevealed ? (
                <EyeOff className="h-3 w-3 text-text-muted shrink-0" />
              ) : (
                <Eye className="h-3 w-3 text-text-muted shrink-0" />
              )}
            </button>
          )
        },
      },
      {
        key: 'source',
        label: 'Source',
        render: (val) => (
          <span className="text-text-secondary">{val ? String(val) : '--'}</span>
        ),
      },
      {
        key: 'host',
        label: 'Host',
        sortable: true,
        render: (val) => (
          <span className="text-accent-blue">{val ? String(val) : '--'}</span>
        ),
      },
      {
        key: 'verified',
        label: 'Verified',
        render: (val) =>
          val === true ? (
            <CheckCircle2 className="h-4 w-4 text-accent-green" />
          ) : val === false ? (
            <XCircle className="h-4 w-4 text-danger" />
          ) : (
            <span className="text-text-muted">--</span>
          ),
      },
      {
        key: 'created_at',
        label: 'Created',
        sortable: true,
        render: (val) => (
          <span className="text-text-muted text-xs">{formatDate(val as string | undefined)}</span>
        ),
      },
      {
        key: '_actions' as keyof CredentialData & string,
        label: '',
        render: (_val, row) => (
          <button
            onClick={(e) => {
              e.stopPropagation()
              setDeleteConfirm(row.id)
            }}
            className="text-text-muted hover:text-danger transition-colors cursor-pointer p-1"
            title="Delete"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        ),
      },
    ],
    [revealedIds, toggleReveal],
  )

  return (
    <div className="page-enter flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-6 py-4 border-b border-border shrink-0">
        <div className="flex items-center gap-3">
          <KeyRound className="h-5 w-5 text-accent-red" />
          <h1 className="text-base font-mono font-semibold uppercase tracking-wider text-text-bright">
            Credentials
          </h1>
          {credentials && (
            <Badge variant="default" size="md">
              {filteredCredentials.length}
            </Badge>
          )}
        </div>

        <div className="flex items-center gap-2">
          {/* Export Dropdown */}
          <div className="relative">
            <Button
              variant="secondary"
              size="sm"
              icon={<Download className="h-4 w-4" />}
              onClick={() => setExportOpen((p) => !p)}
            >
              Export
              <ChevronDown className="h-3 w-3" />
            </Button>
            {exportOpen && (
              <>
                <div className="fixed inset-0 z-10" onClick={() => setExportOpen(false)} />
                <div className="absolute right-0 top-full mt-1 z-20 bg-bg-elevated border border-border shadow-lg min-w-[120px]">
                  <button
                    onClick={handleExportJSON}
                    className="block w-full text-left px-4 py-2 text-sm font-mono text-text-primary hover:bg-bg-hover transition-colors cursor-pointer"
                  >
                    JSON
                  </button>
                  <button
                    onClick={handleExportCSV}
                    className="block w-full text-left px-4 py-2 text-sm font-mono text-text-primary hover:bg-bg-hover transition-colors cursor-pointer"
                  >
                    CSV
                  </button>
                </div>
              </>
            )}
          </div>

          <Button
            variant="primary"
            size="sm"
            icon={<Plus className="h-4 w-4" />}
            onClick={() => setAddModalOpen(true)}
          >
            Add Credential
          </Button>
        </div>
      </div>

      {/* Type Filters */}
      <div className="flex items-center gap-1 px-6 py-2 border-b border-border overflow-x-auto shrink-0">
        {CREDENTIAL_TYPES.map((ct) => (
          <button
            key={ct}
            onClick={() => setActiveType(ct)}
            className={`px-3 py-1.5 text-xs font-mono font-medium uppercase tracking-wider transition-colors duration-150 cursor-pointer whitespace-nowrap ${
              activeType === ct
                ? 'bg-accent-red/15 text-accent-red border border-accent-red/30'
                : 'text-text-secondary hover:text-text-primary hover:bg-bg-hover border border-transparent'
            }`}
          >
            {ct}
          </button>
        ))}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-hidden flex">
        <div className={`flex-1 overflow-auto ${selectedCred ? 'border-r border-border' : ''}`}>
          {loading && (
            <div className="flex items-center justify-center h-48 gap-3">
              <Spinner size="md" />
              <span className="text-text-muted text-sm font-mono">Loading credentials...</span>
            </div>
          )}

          {error && (
            <div className="flex items-center justify-center h-48">
              <span className="text-danger text-sm font-mono">Error: {error}</span>
            </div>
          )}

          {!loading && !error && (
            <DataTable
              columns={columns}
              data={filteredCredentials}
              onRowClick={(row) => setSelectedCred(row)}
              selectedId={selectedCred?.id}
              emptyMessage="No credentials found. Add credentials or run harvest modules."
            />
          )}
        </div>

        {/* Detail Panel */}
        {selectedCred && (
          <div className="w-80 shrink-0 overflow-y-auto bg-bg-secondary p-5 flex flex-col gap-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-mono font-semibold text-text-bright uppercase tracking-wider">
                Detail
              </h3>
              <button
                onClick={() => setSelectedCred(null)}
                className="text-text-muted hover:text-text-primary transition-colors cursor-pointer"
              >
                <XCircle className="h-4 w-4" />
              </button>
            </div>

            <div className="flex flex-col gap-3 text-sm">
              <DetailRow label="ID" value={selectedCred.id} mono />
              <DetailRow label="Username" value={selectedCred.username} />
              <DetailRow label="Domain" value={selectedCred.domain ?? '--'} />
              <DetailRow label="Type" value={selectedCred.type} />
              <DetailRow label="Secret" value={selectedCred.secret ?? '--'} mono sensitive />
              <DetailRow label="Source" value={selectedCred.source ?? '--'} />
              <DetailRow label="Host" value={selectedCred.host ?? '--'} />
              <DetailRow label="Verified" value={selectedCred.verified === true ? 'Yes' : selectedCred.verified === false ? 'No' : '--'} />
              <DetailRow label="Created" value={formatDate(selectedCred.created_at)} />
            </div>
          </div>
        )}
      </div>

      {/* Add Credential Modal */}
      <Modal
        isOpen={addModalOpen}
        onClose={() => {
          setAddModalOpen(false)
          setFormData(EMPTY_FORM)
        }}
        title="Add Credential"
        size="md"
        footer={
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={() => { setAddModalOpen(false); setFormData(EMPTY_FORM) }}>
              Cancel
            </Button>
            <Button variant="primary" loading={submitting} onClick={handleAddCredential}>
              Create
            </Button>
          </div>
        }
      >
        <div className="flex flex-col gap-4">
          <FormField
            label="Username"
            required
            value={formData.username}
            onChange={(v) => setFormData((p) => ({ ...p, username: v }))}
          />
          <FormField
            label="Domain"
            value={formData.domain}
            onChange={(v) => setFormData((p) => ({ ...p, domain: v }))}
          />
          <div className="flex flex-col gap-1">
            <label className="text-xs font-mono text-text-secondary uppercase tracking-wide">
              Type <span className="text-accent-red">*</span>
            </label>
            <select
              value={formData.type}
              onChange={(e) => setFormData((p) => ({ ...p, type: e.target.value }))}
              className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-1.5 focus:border-accent-red focus:outline-none"
            >
              {CREDENTIAL_TYPES.filter((t) => t !== 'All').map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </div>
          <FormField
            label="Secret"
            required
            value={formData.secret}
            onChange={(v) => setFormData((p) => ({ ...p, secret: v }))}
            type="password"
          />
          <FormField
            label="Source"
            value={formData.source}
            onChange={(v) => setFormData((p) => ({ ...p, source: v }))}
            placeholder="e.g., mimikatz, hashdump"
          />
          <FormField
            label="Host"
            value={formData.host}
            onChange={(v) => setFormData((p) => ({ ...p, host: v }))}
            placeholder="e.g., 10.0.0.5"
          />
        </div>
      </Modal>

      {/* Delete Confirmation Modal */}
      <Modal
        isOpen={deleteConfirm !== null}
        onClose={() => setDeleteConfirm(null)}
        title="Confirm Delete"
        size="sm"
        footer={
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={() => setDeleteConfirm(null)}>
              Cancel
            </Button>
            <Button variant="danger" onClick={() => deleteConfirm && handleDelete(deleteConfirm)}>
              Delete
            </Button>
          </div>
        }
      >
        <p className="text-sm text-text-secondary">
          Are you sure you want to delete this credential? This action cannot be undone.
        </p>
      </Modal>
    </div>
  )
}

/* ----- Helpers ----- */

function DetailRow({
  label,
  value,
  mono,
  sensitive,
}: {
  label: string
  value: string
  mono?: boolean
  sensitive?: boolean
}) {
  const [revealed, setRevealed] = useState(false)

  return (
    <div className="flex flex-col gap-0.5">
      <span className="text-[0.625rem] font-mono text-text-muted uppercase tracking-wider">{label}</span>
      <div className="flex items-center gap-2">
        <span className={`text-text-primary break-all ${mono ? 'font-mono text-xs' : ''}`}>
          {sensitive && !revealed ? '\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022' : value}
        </span>
        {sensitive && (
          <button
            onClick={() => setRevealed((p) => !p)}
            className="text-text-muted hover:text-text-primary transition-colors cursor-pointer shrink-0"
          >
            {revealed ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
          </button>
        )}
      </div>
    </div>
  )
}

function FormField({
  label,
  required,
  value,
  onChange,
  placeholder,
  type = 'text',
}: {
  label: string
  required?: boolean
  value: string
  onChange: (v: string) => void
  placeholder?: string
  type?: string
}) {
  return (
    <div className="flex flex-col gap-1">
      <label className="text-xs font-mono text-text-secondary uppercase tracking-wide">
        {label}
        {required && <span className="text-accent-red ml-1">*</span>}
      </label>
      <input
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-1.5 focus:border-accent-red focus:outline-none placeholder:text-text-muted"
      />
    </div>
  )
}
