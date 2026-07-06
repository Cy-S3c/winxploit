import { clsx } from 'clsx'
import type { ModuleData } from '@/api/client'
import Card from '@/components/ui/Card'
import OpsecBadge from '@/components/shared/OpsecBadge'

interface ModuleCardProps {
  module: ModuleData
  onClick?: (module: ModuleData) => void
  className?: string
}

/** Maximum description length before truncation. */
const DESC_MAX = 120

function truncate(text: string, max: number): string {
  if (text.length <= max) return text
  return text.slice(0, max).trimEnd() + '...'
}

/** Map reliability strings to a visual indicator. */
function reliabilityIndicator(reliability?: string): { color: string; label: string } | null {
  if (!reliability) return null
  const normalized = reliability.toLowerCase().trim()

  switch (normalized) {
    case 'excellent':
      return { color: 'text-accent-green', label: 'EXCELLENT' }
    case 'great':
      return { color: 'text-accent-green', label: 'GREAT' }
    case 'good':
      return { color: 'text-accent-blue', label: 'GOOD' }
    case 'average':
    case 'normal':
      return { color: 'text-accent-amber', label: 'AVERAGE' }
    case 'low':
      return { color: 'text-danger', label: 'LOW' }
    case 'manual':
      return { color: 'text-text-muted', label: 'MANUAL' }
    default:
      return { color: 'text-text-secondary', label: normalized.toUpperCase() }
  }
}

export default function ModuleCard({ module, onClick, className }: ModuleCardProps) {
  const reliability = reliabilityIndicator(module.reliability)
  const mitreIds = module.mitre_ids ?? []

  return (
    <div
      className={clsx(
        'cursor-pointer group',
        'transition-colors duration-150',
        className,
      )}
      onClick={() => onClick?.(module)}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onClick?.(module)
        }
      }}
      aria-label={`Module: ${module.name}`}
    >
      <Card
        noPadding
        className="group-hover:bg-bg-hover group-hover:border-border-light h-full"
      >
        <div className="flex flex-col gap-2.5 p-4">
          {/* Module path */}
          <span className="text-[0.6875rem] font-mono text-text-muted tracking-wide leading-none select-all">
            {module.path}
          </span>

          {/* Module name */}
          <h3 className="text-sm font-semibold text-text-bright leading-tight group-hover:text-accent-red transition-colors duration-150">
            {module.name}
          </h3>

          {/* Description */}
          {module.description && (
            <p className="text-xs text-text-secondary leading-relaxed">
              {truncate(module.description, DESC_MAX)}
            </p>
          )}

          {/* Metadata row: OPSEC badge + reliability */}
          <div className="flex items-center gap-2 flex-wrap mt-auto pt-1">
            {module.opsec_rating && (
              <OpsecBadge level={module.opsec_rating} />
            )}

            {reliability && (
              <span
                className={clsx(
                  'inline-flex items-center gap-1 text-[0.625rem] font-mono font-semibold tracking-wide',
                  reliability.color,
                )}
                title={`Reliability: ${reliability.label}`}
              >
                <span className="h-1 w-1 rounded-full bg-current shrink-0" aria-hidden="true" />
                {reliability.label}
              </span>
            )}
          </div>

          {/* MITRE ATT&CK IDs */}
          {mitreIds.length > 0 && (
            <div className="flex items-center gap-1 flex-wrap">
              {mitreIds.map((id) => (
                <span
                  key={id}
                  className="inline-block px-1.5 py-px text-[0.5625rem] font-mono text-accent-purple bg-accent-purple/10 rounded-sm tracking-wide"
                  title={`MITRE ATT&CK: ${id}`}
                >
                  {id}
                </span>
              ))}
            </div>
          )}
        </div>
      </Card>
    </div>
  )
}
