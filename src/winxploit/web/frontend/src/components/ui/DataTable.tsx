import { useState, useMemo, useCallback, type ReactNode } from 'react'
import { clsx } from 'clsx'
import { ChevronUp, ChevronDown } from 'lucide-react'

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

export interface Column<T> {
  key: string
  label: string
  sortable?: boolean
  render?: (value: unknown, row: T) => ReactNode
}

interface DataTableProps<T extends object = Record<string, unknown>> {
  columns: Column<T>[]
  data: T[]
  onRowClick?: (row: T) => void
  selectedId?: string
  emptyMessage?: string
  className?: string
  /** Key path used to extract the row id for selection highlighting (default: "id") */
  idKey?: string
}

type SortDir = 'asc' | 'desc'

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

function getNestedValue(obj: Record<string, unknown>, path: string): unknown {
  return path.split('.').reduce<unknown>((acc, part) => {
    if (acc !== null && acc !== undefined && typeof acc === 'object') {
      return (acc as Record<string, unknown>)[part]
    }
    return undefined
  }, obj)
}

function compare(a: unknown, b: unknown): number {
  if (a === b) return 0
  if (a === null || a === undefined) return 1
  if (b === null || b === undefined) return -1
  if (typeof a === 'number' && typeof b === 'number') return a - b
  return String(a).localeCompare(String(b))
}

/* ------------------------------------------------------------------ */
/*  Component                                                          */
/* ------------------------------------------------------------------ */

export default function DataTable<T extends object = Record<string, unknown>>({
  columns,
  data,
  onRowClick,
  selectedId,
  emptyMessage = 'No data available.',
  className,
  idKey = 'id',
}: DataTableProps<T>) {
  const [sortKey, setSortKey] = useState<string | null>(null)
  const [sortDir, setSortDir] = useState<SortDir>('asc')

  /* ---- Sorting ---- */
  const handleSort = useCallback(
    (key: string, sortable?: boolean) => {
      if (!sortable) return
      if (sortKey === key) {
        setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'))
      } else {
        setSortKey(key)
        setSortDir('asc')
      }
    },
    [sortKey],
  )

  const sortedData = useMemo(() => {
    if (!sortKey) return data
    const slice = [...data]
    slice.sort((a, b) => {
      const av = getNestedValue(a as Record<string, unknown>, sortKey)
      const bv = getNestedValue(b as Record<string, unknown>, sortKey)
      const result = compare(av, bv)
      return sortDir === 'asc' ? result : -result
    })
    return slice
  }, [data, sortKey, sortDir])

  /* ---- Render ---- */
  return (
    <div className={clsx('overflow-auto', className)}>
      <table className="data-table">
        <thead>
          <tr>
            {columns.map((col) => (
              <th
                key={col.key}
                onClick={() => handleSort(col.key, col.sortable)}
                className={clsx(!col.sortable && 'cursor-default')}
              >
                <span className="inline-flex items-center gap-1">
                  {col.label}
                  {col.sortable && sortKey === col.key && (
                    sortDir === 'asc' ? (
                      <ChevronUp className="h-3 w-3 text-accent-red" />
                    ) : (
                      <ChevronDown className="h-3 w-3 text-accent-red" />
                    )
                  )}
                </span>
              </th>
            ))}
          </tr>
        </thead>

        <tbody>
          {sortedData.length === 0 ? (
            <tr>
              <td
                colSpan={columns.length}
                className="text-center py-8 text-text-muted text-sm"
              >
                {emptyMessage}
              </td>
            </tr>
          ) : (
            sortedData.map((row, idx) => {
              const rowId = String(getNestedValue(row as Record<string, unknown>, idKey) ?? idx)
              const isSelected = selectedId !== undefined && rowId === selectedId

              return (
                <tr
                  key={rowId}
                  onClick={() => onRowClick?.(row)}
                  className={clsx(
                    isSelected && 'selected',
                    onRowClick && 'cursor-pointer',
                  )}
                >
                  {columns.map((col) => {
                    const value = getNestedValue(row as Record<string, unknown>, col.key)
                    return (
                      <td key={col.key}>
                        {col.render ? col.render(value, row) : renderValue(value)}
                      </td>
                    )
                  })}
                </tr>
              )
            })
          )}
        </tbody>
      </table>
    </div>
  )
}

/** Default value renderer for cells */
function renderValue(value: unknown): ReactNode {
  if (value === null || value === undefined) {
    return <span className="text-text-muted">--</span>
  }
  if (typeof value === 'boolean') {
    return value ? (
      <span className="text-accent-green">true</span>
    ) : (
      <span className="text-text-muted">false</span>
    )
  }
  return String(value)
}
