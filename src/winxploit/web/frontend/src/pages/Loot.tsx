import { useState, useMemo, useCallback } from 'react'
import { Archive, Plus, Download, Trash2, FileText, X } from 'lucide-react'
import api, { type LootData } from '@/api/client'
import { useApp } from '@/context/AppContext'
import useApi from '@/hooks/useApi'
import { Button, Badge, DataTable, Modal, Spinner } from '@/components/ui'
import type { Column } from '@/components/ui'

const LOOT_TYPES = ['file', 'config', 'database', 'registry', 'certificate', 'other'] as const

function formatSize(bytes?: number): string {
  if (bytes === undefined || bytes === null) return '--'
  if (bytes === 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const k = 1024
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  const val = bytes / Math.pow(k, i)
  return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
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

function typeBadgeVariant(type: string): 'default' | 'success' | 'warning' | 'danger' | 'info' {
  const map: Record<string, 'default' | 'success' | 'warning' | 'danger' | 'info'> = {
    file: 'default',
    config: 'warning',
    database: 'info',
    registry: 'danger',
    certificate: 'success',
    other: 'default',
  }
  return map[type.toLowerCase()] ?? 'default'
}

function isJsonString(str: string): boolean {
  try {
    JSON.parse(str)
    return true
  } catch {
    return false
  }
}

function prettyContent(content?: string): string {
  if (!content) return ''
  if (isJsonString(content)) {
    try {
      return JSON.stringify(JSON.parse(content), null, 2)
    } catch {
      return content
    }
  }
  return content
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

interface NewLootForm {
  name: string
  type: string
  host: string
  path: string
  content: string
}

const EMPTY_FORM: NewLootForm = {
  name: '',
  type: 'file',
  host: '',
  path: '',
  content: '',
}

export default function Loot() {
  const { notify } = useApp()
  const [selectedLoot, setSelectedLoot] = useState<LootData | null>(null)
  const [addModalOpen, setAddModalOpen] = useState(false)
  const [deleteConfirm, setDeleteConfirm] = useState<string | null>(null)
  const [formData, setFormData] = useState<NewLootForm>(EMPTY_FORM)
  const [submitting, setSubmitting] = useState(false)

  const { data: lootItems, loading, error, refetch } = useApi<LootData[]>(
    (signal) => api.getLoot() as Promise<LootData[]>,
    [],
  )

  const lootList = useMemo(() => lootItems ?? [], [lootItems])

  const handleAddLoot = useCallback(async () => {
    if (!formData.name.trim()) {
      notify('warning', 'Validation', 'Name is required.')
      return
    }
    setSubmitting(true)
    try {
      await api.createLoot({
        name: formData.name,
        type: formData.type,
        host: formData.host || undefined,
        path: formData.path || undefined,
        content: formData.content || undefined,
      })
      notify('success', 'Created', `Loot item "${formData.name}" added.`)
      setAddModalOpen(false)
      setFormData(EMPTY_FORM)
      await refetch()
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to create loot'
      notify('error', 'Error', msg)
    } finally {
      setSubmitting(false)
    }
  }, [formData, notify, refetch])

  const handleDelete = useCallback(async (id: string) => {
    try {
      await api.deleteLoot(id)
      notify('success', 'Deleted', 'Loot item removed.')
      setDeleteConfirm(null)
      if (selectedLoot?.id === id) setSelectedLoot(null)
      await refetch()
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to delete loot'
      notify('error', 'Error', msg)
    }
  }, [notify, refetch, selectedLoot])

  const handleDownload = useCallback((item: LootData) => {
    const content = item.content ?? ''
    const ext = item.type === 'config' ? '.conf' : item.type === 'certificate' ? '.pem' : '.txt'
    downloadBlob(content, `${item.name}${ext}`, 'application/octet-stream')
  }, [])

  const columns: Column<LootData>[] = useMemo(
    () => [
      {
        key: 'id',
        label: 'ID',
        sortable: true,
        render: (val) => (
          <span className="font-mono text-text-muted">{String(val ?? '').slice(0, 8)}</span>
        ),
      },
      {
        key: 'name',
        label: 'Name',
        sortable: true,
        render: (val) => (
          <span className="text-text-bright font-medium">{String(val ?? '--')}</span>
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
        key: 'host',
        label: 'Host',
        sortable: true,
        render: (val) => (
          <span className="text-accent-blue">{val ? String(val) : '--'}</span>
        ),
      },
      {
        key: 'path',
        label: 'Path',
        render: (val) => (
          <span className="font-mono text-text-secondary text-xs">{val ? String(val) : '--'}</span>
        ),
      },
      {
        key: 'size',
        label: 'Size',
        sortable: true,
        render: (val) => (
          <span className="text-text-muted font-mono text-xs">{formatSize(val as number | undefined)}</span>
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
    ],
    [],
  )

  return (
    <div className="page-enter flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-6 py-4 border-b border-border shrink-0">
        <div className="flex items-center gap-3">
          <Archive className="h-5 w-5 text-accent-red" />
          <h1 className="text-base font-mono font-semibold uppercase tracking-wider text-text-bright">
            Loot
          </h1>
          {lootItems && (
            <Badge variant="default" size="md">
              {lootList.length}
            </Badge>
          )}
        </div>

        <Button
          variant="primary"
          size="sm"
          icon={<Plus className="h-4 w-4" />}
          onClick={() => setAddModalOpen(true)}
        >
          Add Loot
        </Button>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-hidden flex">
        {/* Table */}
        <div className={`flex-1 overflow-auto ${selectedLoot ? 'border-r border-border' : ''}`}>
          {loading && (
            <div className="flex items-center justify-center h-48 gap-3">
              <Spinner size="md" />
              <span className="text-text-muted text-sm font-mono">Loading loot...</span>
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
              data={lootList}
              onRowClick={(row) => setSelectedLoot(row)}
              selectedId={selectedLoot?.id}
              emptyMessage="No loot collected. Run harvest or recon modules to gather loot."
            />
          )}
        </div>

        {/* Preview Panel */}
        {selectedLoot && (
          <div className="w-96 shrink-0 overflow-hidden bg-bg-secondary flex flex-col">
            {/* Panel Header */}
            <div className="flex items-center justify-between px-5 py-3 border-b border-border shrink-0">
              <h3 className="text-sm font-mono font-semibold text-text-bright uppercase tracking-wider">
                Preview
              </h3>
              <button
                onClick={() => setSelectedLoot(null)}
                className="text-text-muted hover:text-text-primary transition-colors cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* File Info */}
            <div className="px-5 py-4 border-b border-border shrink-0 flex flex-col gap-2">
              <div className="flex items-center gap-2">
                <FileText className="h-4 w-4 text-accent-red shrink-0" />
                <span className="text-sm text-text-bright font-medium truncate">{selectedLoot.name}</span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <InfoCell label="Type" value={selectedLoot.type.toUpperCase()} />
                <InfoCell label="Host" value={selectedLoot.host ?? '--'} />
                <InfoCell label="Size" value={formatSize(selectedLoot.size)} />
                <InfoCell label="Created" value={formatDate(selectedLoot.created_at)} />
              </div>
              {selectedLoot.path && (
                <div className="flex flex-col gap-0.5">
                  <span className="text-[0.625rem] text-text-muted uppercase tracking-wider font-mono">Path</span>
                  <span className="text-xs font-mono text-text-secondary break-all select-all">
                    {selectedLoot.path}
                  </span>
                </div>
              )}
            </div>

            {/* Content Preview */}
            <div className="flex-1 overflow-auto p-4">
              {selectedLoot.content ? (
                <pre className="bg-bg-primary border border-border p-3 text-xs font-mono text-accent-green whitespace-pre overflow-auto h-full leading-relaxed">
                  {prettyContent(selectedLoot.content)}
                </pre>
              ) : (
                <div className="flex flex-col items-center justify-center h-full gap-2 text-text-muted">
                  <FileText className="h-8 w-8" />
                  <span className="text-xs font-mono">No content available</span>
                </div>
              )}
            </div>

            {/* Panel Actions */}
            <div className="flex items-center gap-2 px-5 py-3 border-t border-border shrink-0">
              <Button
                variant="secondary"
                size="sm"
                icon={<Download className="h-4 w-4" />}
                onClick={() => handleDownload(selectedLoot)}
                disabled={!selectedLoot.content}
              >
                Download
              </Button>
              <Button
                variant="danger"
                size="sm"
                icon={<Trash2 className="h-4 w-4" />}
                onClick={() => setDeleteConfirm(selectedLoot.id)}
              >
                Delete
              </Button>
            </div>
          </div>
        )}
      </div>

      {/* Add Loot Modal */}
      <Modal
        isOpen={addModalOpen}
        onClose={() => {
          setAddModalOpen(false)
          setFormData(EMPTY_FORM)
        }}
        title="Add Loot"
        size="lg"
        footer={
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={() => { setAddModalOpen(false); setFormData(EMPTY_FORM) }}>
              Cancel
            </Button>
            <Button variant="primary" loading={submitting} onClick={handleAddLoot}>
              Create
            </Button>
          </div>
        }
      >
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-1">
            <label className="text-xs font-mono text-text-secondary uppercase tracking-wide">
              Name <span className="text-accent-red">*</span>
            </label>
            <input
              type="text"
              value={formData.name}
              onChange={(e) => setFormData((p) => ({ ...p, name: e.target.value }))}
              placeholder="e.g., SAM hive dump"
              className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-1.5 focus:border-accent-red focus:outline-none placeholder:text-text-muted"
            />
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="flex flex-col gap-1">
              <label className="text-xs font-mono text-text-secondary uppercase tracking-wide">
                Type <span className="text-accent-red">*</span>
              </label>
              <select
                value={formData.type}
                onChange={(e) => setFormData((p) => ({ ...p, type: e.target.value }))}
                className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-1.5 focus:border-accent-red focus:outline-none"
              >
                {LOOT_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t.charAt(0).toUpperCase() + t.slice(1)}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-col gap-1">
              <label className="text-xs font-mono text-text-secondary uppercase tracking-wide">Host</label>
              <input
                type="text"
                value={formData.host}
                onChange={(e) => setFormData((p) => ({ ...p, host: e.target.value }))}
                placeholder="e.g., 10.0.0.5"
                className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-1.5 focus:border-accent-red focus:outline-none placeholder:text-text-muted"
              />
            </div>
          </div>

          <div className="flex flex-col gap-1">
            <label className="text-xs font-mono text-text-secondary uppercase tracking-wide">Path</label>
            <input
              type="text"
              value={formData.path}
              onChange={(e) => setFormData((p) => ({ ...p, path: e.target.value }))}
              placeholder="e.g., C:\\Windows\\System32\\config\\SAM"
              className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-1.5 focus:border-accent-red focus:outline-none placeholder:text-text-muted"
            />
          </div>

          <div className="flex flex-col gap-1">
            <label className="text-xs font-mono text-text-secondary uppercase tracking-wide">Content</label>
            <textarea
              value={formData.content}
              onChange={(e) => setFormData((p) => ({ ...p, content: e.target.value }))}
              placeholder="Paste file content here..."
              rows={8}
              className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-2 focus:border-accent-red focus:outline-none placeholder:text-text-muted resize-y"
            />
          </div>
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
          Are you sure you want to delete this loot item? This action cannot be undone.
        </p>
      </Modal>
    </div>
  )
}

/* ----- Helpers ----- */

function InfoCell({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-col gap-0.5">
      <span className="text-[0.625rem] text-text-muted uppercase tracking-wider font-mono">{label}</span>
      <span className="text-text-secondary truncate">{value}</span>
    </div>
  )
}
