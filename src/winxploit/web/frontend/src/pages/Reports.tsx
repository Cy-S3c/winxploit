import { useState, useMemo, useCallback } from 'react'
import {
  FileText,
  FileJson,
  FileSpreadsheet,
  FileCode2,
  Download,
  Trash2,
  Sparkles,
  ClipboardList,
  BookOpen,
  CalendarDays,
  Server,
  CheckSquare,
} from 'lucide-react'
import api, { type ReportData } from '@/api/client'
import { useApp } from '@/context/AppContext'
import useApi from '@/hooks/useApi'
import { Card, Badge, Button, DataTable, Modal, Spinner, StatusIndicator } from '@/components/ui'
import type { Column } from '@/components/ui'

/* ------------------------------------------------------------------ */
/*  Format & template options                                          */
/* ------------------------------------------------------------------ */

interface FormatOption {
  key: string
  label: string
  icon: React.ReactNode
}

const FORMAT_OPTIONS: FormatOption[] = [
  { key: 'html', label: 'HTML', icon: <FileCode2 className="h-5 w-5" /> },
  { key: 'pdf', label: 'PDF', icon: <FileText className="h-5 w-5" /> },
  { key: 'json', label: 'JSON', icon: <FileJson className="h-5 w-5" /> },
  { key: 'csv', label: 'CSV', icon: <FileSpreadsheet className="h-5 w-5" /> },
]

interface TemplateOption {
  key: string
  label: string
  description: string
  icon: React.ReactNode
}

const TEMPLATE_OPTIONS: TemplateOption[] = [
  {
    key: 'executive',
    label: 'Executive Summary',
    description: 'High-level findings for stakeholders',
    icon: <Sparkles className="h-4 w-4" />,
  },
  {
    key: 'technical',
    label: 'Technical Detail',
    description: 'Full technical details with evidence',
    icon: <ClipboardList className="h-4 w-4" />,
  },
  {
    key: 'full',
    label: 'Full Report',
    description: 'Complete report with all sections',
    icon: <BookOpen className="h-4 w-4" />,
  },
]

/* ------------------------------------------------------------------ */
/*  Report status helpers                                              */
/* ------------------------------------------------------------------ */

type ReportStatus = 'generating' | 'complete' | 'failed'

function mapReportStatus(status?: string): 'connected' | 'disconnected' | 'warning' {
  const s = (status ?? 'unknown').toLowerCase()
  if (s === 'complete' || s === 'completed') return 'connected'
  if (s === 'failed' || s === 'error') return 'disconnected'
  return 'warning'
}

function statusLabel(status?: string): string {
  const s = (status ?? 'unknown').toLowerCase()
  if (s === 'complete' || s === 'completed') return 'Complete'
  if (s === 'failed' || s === 'error') return 'Failed'
  if (s === 'generating') return 'Generating'
  return 'Unknown'
}

/* ------------------------------------------------------------------ */
/*  Reports page                                                       */
/* ------------------------------------------------------------------ */

export default function Reports() {
  const { notify } = useApp()

  /* ---- Generate report state ---- */
  const [selectedFormat, setSelectedFormat] = useState<string>('html')
  const [selectedTemplate, setSelectedTemplate] = useState<string>('executive')
  const [scopeAll, setScopeAll] = useState(true)
  const [scopeHosts, setScopeHosts] = useState(false)
  const [scopeDateRange, setScopeDateRange] = useState(false)
  const [hostInput, setHostInput] = useState('')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')
  const [generating, setGenerating] = useState(false)

  /* ---- Delete modal ---- */
  const [deleteTarget, setDeleteTarget] = useState<ReportData | null>(null)

  /* ---- Report history ---- */
  const { data: reports, loading, refetch } = useApi<ReportData[]>(
    (signal) => api.request<ReportData[]>('GET', '/api/v1/reports', undefined, signal),
    [],
  )

  const reportList = useMemo(
    () => (reports ?? []) as (ReportData & Record<string, unknown>)[],
    [reports],
  )

  /* ---- Generate handler ---- */
  const handleGenerate = useCallback(async () => {
    setGenerating(true)
    try {
      const scope: Record<string, unknown> = { all: scopeAll }
      if (scopeHosts && hostInput.trim()) {
        scope.hosts = hostInput.split(',').map((h) => h.trim())
      }
      if (scopeDateRange && dateFrom && dateTo) {
        scope.date_from = dateFrom
        scope.date_to = dateTo
      }

      await api.generateReport({
        format: selectedFormat,
        template: selectedTemplate,
        scope,
      })
      notify('success', 'Report Queued', `Generating ${selectedFormat.toUpperCase()} report...`)
      await refetch()
    } catch (err) {
      notify('error', 'Generation Failed', err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setGenerating(false)
    }
  }, [selectedFormat, selectedTemplate, scopeAll, scopeHosts, scopeDateRange, hostInput, dateFrom, dateTo, notify, refetch])

  /* ---- Delete handler ---- */
  const handleDelete = useCallback(async () => {
    if (!deleteTarget) return
    try {
      await api.request('DELETE', `/api/v1/reports/${deleteTarget.id}`)
      notify('success', 'Report Deleted')
      setDeleteTarget(null)
      await refetch()
    } catch (err) {
      notify('error', 'Delete Failed', err instanceof Error ? err.message : 'Unknown error')
    }
  }, [deleteTarget, notify, refetch])

  /* ---- Table columns ---- */
  const reportColumns: Column<ReportData & Record<string, unknown>>[] = useMemo(
    () => [
      {
        key: 'name',
        label: 'Name',
        sortable: true,
        render: (v) => (
          <span className="text-text-bright font-mono text-xs">{String(v ?? 'Untitled')}</span>
        ),
      },
      {
        key: 'format',
        label: 'Format',
        sortable: true,
        render: (v) => (
          <Badge variant="info" size="sm">
            {String(v ?? '--').toUpperCase()}
          </Badge>
        ),
      },
      {
        key: 'status',
        label: 'Status',
        sortable: true,
        render: (v) => (
          <StatusIndicator
            status={mapReportStatus(v as string)}
            label={statusLabel(v as string)}
          />
        ),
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
        key: 'id',
        label: 'Actions',
        render: (_, row) => (
          <div className="flex items-center gap-1">
            {(row.status === 'complete' || row.status === 'completed') && (
              <Button
                variant="ghost"
                size="sm"
                icon={<Download className="h-3.5 w-3.5" />}
                onClick={(e) => {
                  e.stopPropagation()
                  if (row.path) {
                    window.open(`${api.getToken() ? '' : ''}${row.path as string}`, '_blank')
                  }
                }}
              >
                Download
              </Button>
            )}
            <Button
              variant="ghost"
              size="sm"
              icon={<Trash2 className="h-3.5 w-3.5 text-accent-red" />}
              onClick={(e) => {
                e.stopPropagation()
                setDeleteTarget(row as ReportData)
              }}
            />
          </div>
        ),
      },
    ],
    [],
  )

  /* ---- Checkbox helper ---- */
  const Checkbox = ({
    checked,
    onChange,
    label,
  }: {
    checked: boolean
    onChange: (v: boolean) => void
    label: string
  }) => (
    <label className="flex items-center gap-2 cursor-pointer group">
      <span
        className={`
          h-4 w-4 rounded-sm border flex items-center justify-center transition-all
          ${checked
            ? 'bg-accent-red border-accent-red'
            : 'border-border-light bg-bg-surface group-hover:border-text-muted'
          }
        `}
      >
        {checked && <CheckSquare className="h-3 w-3 text-white" />}
      </span>
      <span className="text-sm text-text-secondary group-hover:text-text-primary transition-colors">
        {label}
      </span>
    </label>
  )

  return (
    <div className="page-enter flex flex-col gap-6 p-6 overflow-y-auto h-full">
      {/* ---- Header ---- */}
      <div>
        <h1 className="text-lg font-mono font-bold uppercase tracking-wider text-text-bright">
          Reports
        </h1>
        <p className="text-xs text-text-muted font-mono mt-0.5">
          Generate and manage engagement reports
        </p>
      </div>

      {/* ---- Generate Report Section ---- */}
      <Card title="Generate Report">
        <div className="space-y-5">
          {/* Format selector */}
          <div>
            <h4 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary mb-3">
              Format
            </h4>
            <div className="grid grid-cols-4 gap-3">
              {FORMAT_OPTIONS.map((fmt) => {
                const isActive = selectedFormat === fmt.key
                return (
                  <button
                    key={fmt.key}
                    onClick={() => setSelectedFormat(fmt.key)}
                    className={`
                      flex items-center gap-3 bg-bg-surface border rounded-sm p-3 transition-all duration-200 cursor-pointer
                      ${isActive
                        ? 'border-accent-red shadow-[0_0_10px_rgba(255,20,60,0.2)] text-text-bright'
                        : 'border-border hover:border-border-light text-text-secondary'
                      }
                    `}
                  >
                    <span className={isActive ? 'text-accent-red' : 'text-text-muted'}>
                      {fmt.icon}
                    </span>
                    <span className="text-sm font-mono font-semibold uppercase tracking-wider">
                      {fmt.label}
                    </span>
                  </button>
                )
              })}
            </div>
          </div>

          {/* Template selector */}
          <div>
            <h4 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary mb-3">
              Template
            </h4>
            <div className="grid grid-cols-3 gap-3">
              {TEMPLATE_OPTIONS.map((tpl) => {
                const isActive = selectedTemplate === tpl.key
                return (
                  <button
                    key={tpl.key}
                    onClick={() => setSelectedTemplate(tpl.key)}
                    className={`
                      flex items-start gap-3 bg-bg-surface border rounded-sm p-3 text-left transition-all duration-200 cursor-pointer
                      ${isActive
                        ? 'border-accent-red shadow-[0_0_10px_rgba(255,20,60,0.2)]'
                        : 'border-border hover:border-border-light'
                      }
                    `}
                  >
                    <span className={`mt-0.5 ${isActive ? 'text-accent-red' : 'text-text-muted'}`}>
                      {tpl.icon}
                    </span>
                    <div>
                      <p className={`text-sm font-mono font-semibold ${isActive ? 'text-text-bright' : 'text-text-secondary'}`}>
                        {tpl.label}
                      </p>
                      <p className="text-xs text-text-muted mt-0.5">{tpl.description}</p>
                    </div>
                  </button>
                )
              })}
            </div>
          </div>

          {/* Scope section */}
          <div>
            <h4 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary mb-3">
              Scope
            </h4>
            <div className="space-y-3">
              <Checkbox checked={scopeAll} onChange={setScopeAll} label="All Findings" />

              <div>
                <Checkbox checked={scopeHosts} onChange={setScopeHosts} label="Specific Hosts" />
                {scopeHosts && (
                  <div className="mt-2 ml-6">
                    <div className="flex items-center gap-2">
                      <Server className="h-4 w-4 text-text-muted shrink-0" />
                      <input
                        type="text"
                        value={hostInput}
                        onChange={(e) => setHostInput(e.target.value)}
                        placeholder="e.g. 10.0.0.1, DC01"
                        className="flex-1 bg-bg-surface border border-border rounded-sm px-3 py-1.5 text-sm font-mono text-text-primary placeholder:text-text-muted focus:border-accent-red focus:outline-none transition-colors"
                      />
                    </div>
                  </div>
                )}
              </div>

              <div>
                <Checkbox checked={scopeDateRange} onChange={setScopeDateRange} label="Date Range" />
                {scopeDateRange && (
                  <div className="mt-2 ml-6 flex items-center gap-2">
                    <CalendarDays className="h-4 w-4 text-text-muted shrink-0" />
                    <input
                      type="date"
                      value={dateFrom}
                      onChange={(e) => setDateFrom(e.target.value)}
                      className="bg-bg-surface border border-border rounded-sm px-3 py-1.5 text-sm font-mono text-text-primary focus:border-accent-red focus:outline-none transition-colors"
                    />
                    <span className="text-text-muted text-xs font-mono">to</span>
                    <input
                      type="date"
                      value={dateTo}
                      onChange={(e) => setDateTo(e.target.value)}
                      className="bg-bg-surface border border-border rounded-sm px-3 py-1.5 text-sm font-mono text-text-primary focus:border-accent-red focus:outline-none transition-colors"
                    />
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Generate button */}
          <div className="flex items-center gap-4 pt-2">
            <Button
              variant="primary"
              size="lg"
              icon={<FileText className="h-4 w-4" />}
              loading={generating}
              onClick={handleGenerate}
            >
              Generate Report
            </Button>
            {generating && (
              <div className="flex items-center gap-2">
                <Spinner size="sm" />
                <span className="text-xs font-mono text-text-muted animate-pulse">
                  Generating {selectedFormat.toUpperCase()} report...
                </span>
              </div>
            )}
          </div>
        </div>
      </Card>

      {/* ---- Report History Table ---- */}
      <Card
        title="Report History"
        headerActions={
          <Badge variant="default" size="sm">
            {reportList.length}
          </Badge>
        }
        noPadding
      >
        {loading ? (
          <div className="flex items-center justify-center py-12">
            <Spinner size="md" />
          </div>
        ) : (
          <DataTable
            columns={reportColumns}
            data={reportList}
            emptyMessage="No reports generated yet. Create your first report above."
          />
        )}
      </Card>

      {/* ---- Delete Confirmation Modal ---- */}
      <Modal
        isOpen={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        title="Delete Report"
        size="sm"
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setDeleteTarget(null)}>
              Cancel
            </Button>
            <Button variant="danger" size="sm" onClick={handleDelete}>
              Delete
            </Button>
          </>
        }
      >
        <p className="text-sm text-text-primary">
          Are you sure you want to delete{' '}
          <strong className="text-text-bright">{deleteTarget?.name ?? 'this report'}</strong>?
          This action cannot be undone.
        </p>
      </Modal>
    </div>
  )
}
