import { useState, useMemo, useCallback } from 'react'
import { Search, Play, CheckCircle, X, Boxes } from 'lucide-react'
import api, { type ModuleData, type ModuleOption } from '@/api/client'
import { useApp } from '@/context/AppContext'
import useApi from '@/hooks/useApi'
import { Button, Badge, Modal, Spinner } from '@/components/ui'
import ModuleCard from '@/components/shared/ModuleCard'
import OpsecBadge from '@/components/shared/OpsecBadge'

const CATEGORIES = [
  'All',
  'Recon',
  'Escalation',
  'Credential',
  'AD',
  'Lateral',
  'Evasion',
  'Persistence',
  'Relay',
  'Auxiliary',
] as const

type Category = (typeof CATEGORIES)[number]

// Map UI category names to module name prefixes/keywords
const CATEGORY_PREFIXES: Record<string, string[]> = {
  recon: ['recon/'],
  escalation: ['escalate/', 'escalation/'],
  credential: ['credential/', 'harvest/'],
  ad: ['ad/'],
  lateral: ['lateral/'],
  evasion: ['evasion/'],
  persistence: ['persistence/', 'persist/'],
  relay: ['ad/relay', 'ad/coerce', 'ad/coercion'],
  auxiliary: ['auxiliary/'],
}

interface ModuleRunResult {
  output?: string
  status?: string
  error?: string
  [key: string]: unknown
}

function OptionField({
  option,
  value,
  onChange,
}: {
  option: ModuleOption
  value: string
  onChange: (name: string, value: string) => void
}) {
  const id = `opt-${option.name}`

  if (option.choices && option.choices.length > 0) {
    return (
      <div className="flex flex-col gap-1">
        <label htmlFor={id} className="text-xs font-mono text-text-secondary uppercase tracking-wide">
          {option.name}
          {option.required && <span className="text-accent-red ml-1">*</span>}
        </label>
        <select
          id={id}
          value={value}
          onChange={(e) => onChange(option.name, e.target.value)}
          className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-1.5 focus:border-accent-red focus:outline-none"
        >
          <option value="">-- select --</option>
          {option.choices.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
        <span className="text-[0.625rem] text-text-muted">{option.description}</span>
      </div>
    )
  }

  if (option.type === 'boolean') {
    return (
      <div className="flex items-center gap-3">
        <input
          id={id}
          type="checkbox"
          checked={value === 'true'}
          onChange={(e) => onChange(option.name, String(e.target.checked))}
          className="accent-accent-red h-4 w-4"
        />
        <div className="flex flex-col">
          <label htmlFor={id} className="text-xs font-mono text-text-secondary uppercase tracking-wide cursor-pointer">
            {option.name}
            {option.required && <span className="text-accent-red ml-1">*</span>}
          </label>
          <span className="text-[0.625rem] text-text-muted">{option.description}</span>
        </div>
      </div>
    )
  }

  if (option.type === 'integer') {
    return (
      <div className="flex flex-col gap-1">
        <label htmlFor={id} className="text-xs font-mono text-text-secondary uppercase tracking-wide">
          {option.name}
          {option.required && <span className="text-accent-red ml-1">*</span>}
        </label>
        <input
          id={id}
          type="number"
          value={value}
          onChange={(e) => onChange(option.name, e.target.value)}
          placeholder={option.default ?? ''}
          className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-1.5 focus:border-accent-red focus:outline-none"
        />
        <span className="text-[0.625rem] text-text-muted">{option.description}</span>
      </div>
    )
  }

  // Default: string input
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-xs font-mono text-text-secondary uppercase tracking-wide">
        {option.name}
        {option.required && <span className="text-accent-red ml-1">*</span>}
      </label>
      <input
        id={id}
        type="text"
        value={value}
        onChange={(e) => onChange(option.name, e.target.value)}
        placeholder={option.default ?? ''}
        className="bg-bg-primary border border-border text-text-primary text-sm font-mono px-3 py-1.5 focus:border-accent-red focus:outline-none"
      />
      <span className="text-[0.625rem] text-text-muted">{option.description}</span>
    </div>
  )
}

export default function Modules() {
  const { notify } = useApp()
  const [activeCategory, setActiveCategory] = useState<Category>('All')
  const [search, setSearch] = useState('')
  const [selectedModule, setSelectedModule] = useState<ModuleData | null>(null)
  const [optionValues, setOptionValues] = useState<Record<string, string>>({})
  const [running, setRunning] = useState(false)
  const [checking, setChecking] = useState(false)
  const [result, setResult] = useState<string | null>(null)

  const { data: modules, loading, error } = useApi<ModuleData[]>(
    (signal) => api.getModules() as Promise<ModuleData[]>,
    [],
  )

  const filteredModules = useMemo(() => {
    if (!modules) return []
    let filtered = modules

    // Filter by category
    if (activeCategory !== 'All') {
      const prefixes = CATEGORY_PREFIXES[activeCategory.toLowerCase()] ?? []
      const relayPrefixes = CATEGORY_PREFIXES['relay'] ?? []
      if (prefixes.length > 0) {
        filtered = filtered.filter((m) => {
          const name = m.name.toLowerCase()
          const matches = prefixes.some((p) => name.startsWith(p))
          // For the AD tab, exclude relay/coercion modules (they have their own tab)
          if (activeCategory === 'AD') {
            const isRelay = relayPrefixes.some((p) => name.startsWith(p))
            return matches && !isRelay
          }
          return matches
        })
      }
    }

    // Filter by search text
    if (search.trim()) {
      const q = search.toLowerCase()
      filtered = filtered.filter(
        (m) =>
          m.name.toLowerCase().includes(q) ||
          m.description.toLowerCase().includes(q),
      )
    }

    return filtered
  }, [modules, activeCategory, search])

  const handleOpenModule = useCallback((mod: ModuleData) => {
    setSelectedModule(mod)
    setResult(null)
    // Initialize option values with defaults
    const defaults: Record<string, string> = {}
    for (const opt of mod.options ?? []) {
      defaults[opt.name] = opt.current ?? opt.default ?? ''
    }
    setOptionValues(defaults)
  }, [])

  const handleCloseModule = useCallback(() => {
    setSelectedModule(null)
    setOptionValues({})
    setResult(null)
  }, [])

  const handleOptionChange = useCallback((name: string, value: string) => {
    setOptionValues((prev) => ({ ...prev, [name]: value }))
  }, [])

  const buildOptions = useCallback((): Record<string, unknown> => {
    const opts: Record<string, unknown> = {}
    for (const [key, val] of Object.entries(optionValues)) {
      if (val !== '') opts[key] = val
    }
    return opts
  }, [optionValues])

  const handleCheck = useCallback(async () => {
    if (!selectedModule) return
    setChecking(true)
    setResult(null)
    try {
      const res = (await api.checkModule(selectedModule.path, buildOptions())) as ModuleRunResult
      setResult(typeof res === 'string' ? res : JSON.stringify(res, null, 2))
      notify('info', 'Check Complete', `Module ${selectedModule.name} check finished.`)
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Check failed'
      setResult(`ERROR: ${msg}`)
      notify('error', 'Check Failed', msg)
    } finally {
      setChecking(false)
    }
  }, [selectedModule, buildOptions, notify])

  const handleRun = useCallback(async () => {
    if (!selectedModule) return
    setRunning(true)
    setResult(null)
    try {
      const res = (await api.runModule(selectedModule.path, buildOptions())) as ModuleRunResult
      setResult(typeof res === 'string' ? res : JSON.stringify(res, null, 2))
      notify('success', 'Module Executed', `${selectedModule.name} completed successfully.`)
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Execution failed'
      setResult(`ERROR: ${msg}`)
      notify('error', 'Execution Failed', msg)
    } finally {
      setRunning(false)
    }
  }, [selectedModule, buildOptions, notify])

  return (
    <div className="page-enter flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-6 py-4 border-b border-border shrink-0">
        <div className="flex items-center gap-3">
          <Boxes className="h-5 w-5 text-accent-red" />
          <h1 className="text-base font-mono font-semibold uppercase tracking-wider text-text-bright">
            Modules
          </h1>
          {modules && (
            <Badge variant="default" size="md">
              {filteredModules.length}
            </Badge>
          )}
        </div>

        {/* Search */}
        <div className="relative w-80">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-text-muted" />
          <input
            type="text"
            placeholder="Search modules..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-bg-primary border border-border text-text-primary text-sm font-mono pl-10 pr-3 py-1.5 focus:border-accent-red focus:outline-none placeholder:text-text-muted"
          />
          {search && (
            <button
              onClick={() => setSearch('')}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Category Tabs */}
      <div className="flex items-center gap-1 px-6 py-2 border-b border-border overflow-x-auto shrink-0">
        {CATEGORIES.map((cat) => (
          <button
            key={cat}
            onClick={() => setActiveCategory(cat)}
            className={`px-3 py-1.5 text-xs font-mono font-medium uppercase tracking-wider transition-colors duration-150 cursor-pointer whitespace-nowrap ${
              activeCategory === cat
                ? 'bg-accent-red/15 text-accent-red border border-accent-red/30'
                : 'text-text-secondary hover:text-text-primary hover:bg-bg-hover border border-transparent'
            }`}
          >
            {cat}
          </button>
        ))}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-6">
        {loading && (
          <div className="flex items-center justify-center h-48 gap-3">
            <Spinner size="md" />
            <span className="text-text-muted text-sm font-mono">Loading modules...</span>
          </div>
        )}

        {error && (
          <div className="flex items-center justify-center h-48">
            <span className="text-danger text-sm font-mono">Error: {error}</span>
          </div>
        )}

        {!loading && !error && filteredModules.length === 0 && (
          <div className="flex flex-col items-center justify-center h-48 gap-2">
            <Boxes className="h-10 w-10 text-text-muted" />
            <span className="text-text-muted text-sm font-mono">No modules found.</span>
          </div>
        )}

        {!loading && !error && filteredModules.length > 0 && (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {filteredModules.map((mod) => (
              <ModuleCard key={mod.path} module={mod} onClick={handleOpenModule} />
            ))}
          </div>
        )}
      </div>

      {/* Module Detail Modal */}
      <Modal
        isOpen={selectedModule !== null}
        onClose={handleCloseModule}
        title={selectedModule?.name ?? 'Module'}
        size="xl"
        footer={
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={handleCloseModule}>
              Close
            </Button>
            <Button
              variant="secondary"
              icon={<CheckCircle className="h-4 w-4" />}
              loading={checking}
              onClick={handleCheck}
            >
              Check
            </Button>
            <Button
              variant="primary"
              icon={<Play className="h-4 w-4" />}
              loading={running}
              onClick={handleRun}
            >
              Run
            </Button>
          </div>
        }
      >
        {selectedModule && (
          <div className="flex flex-col gap-5">
            {/* Module Info */}
            <div className="flex flex-col gap-2">
              <span className="text-xs font-mono text-text-muted select-all">{selectedModule.path}</span>
              <p className="text-sm text-text-secondary leading-relaxed">{selectedModule.description}</p>
              {selectedModule.author && (
                <span className="text-xs text-text-muted">
                  Author: <span className="text-text-secondary">{selectedModule.author}</span>
                </span>
              )}
            </div>

            {/* Badges Row */}
            <div className="flex items-center gap-2 flex-wrap">
              {selectedModule.opsec_rating && <OpsecBadge level={selectedModule.opsec_rating} />}
              {selectedModule.reliability && (
                <Badge variant="info" size="sm">
                  {selectedModule.reliability}
                </Badge>
              )}
              {selectedModule.mitre_ids?.map((id) => (
                <span
                  key={id}
                  className="inline-block px-2 py-0.5 text-[0.625rem] font-mono text-accent-purple bg-accent-purple/10 rounded-sm tracking-wide"
                >
                  {id}
                </span>
              ))}
            </div>

            {/* Options Form */}
            {selectedModule.options && selectedModule.options.length > 0 && (
              <div className="flex flex-col gap-1">
                <h4 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary border-b border-border pb-2 mb-2">
                  Options
                </h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {selectedModule.options.map((opt) => (
                    <OptionField
                      key={opt.name}
                      option={opt}
                      value={optionValues[opt.name] ?? ''}
                      onChange={handleOptionChange}
                    />
                  ))}
                </div>
              </div>
            )}

            {/* Result Output */}
            {result !== null && (
              <div className="flex flex-col gap-1">
                <h4 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary border-b border-border pb-2">
                  Output
                </h4>
                <pre className="bg-bg-primary border border-border p-4 text-xs font-mono text-accent-green overflow-auto max-h-64 whitespace-pre-wrap break-words">
                  {result}
                </pre>
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  )
}
