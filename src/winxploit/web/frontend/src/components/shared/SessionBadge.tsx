import { clsx } from 'clsx'

interface SessionBadgeProps {
  status: string
  className?: string
}

interface StatusConfig {
  dotClass: string
  label: string
  badgeClass: string
}

function resolveStatus(status: string): StatusConfig {
  const normalized = status.toLowerCase().trim()

  if (normalized === 'active') {
    return {
      dotClass: 'bg-accent-green shadow-[0_0_6px_rgba(0,255,65,0.5)]',
      label: 'ACTIVE',
      badgeClass: 'badge-active',
    }
  }

  if (normalized === 'dead' || normalized === 'closed') {
    return {
      dotClass: 'bg-danger shadow-[0_0_6px_rgba(255,68,68,0.5)]',
      label: 'DEAD',
      badgeClass: 'badge-dead',
    }
  }

  return {
    dotClass: 'bg-accent-amber shadow-[0_0_6px_rgba(255,182,39,0.5)]',
    label: status.toUpperCase(),
    badgeClass: 'badge-medium',
  }
}

export default function SessionBadge({ status, className }: SessionBadgeProps) {
  const config = resolveStatus(status)

  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-mono font-semibold tracking-wide rounded-sm',
        config.badgeClass,
        className,
      )}
    >
      <span
        className={clsx('h-1.5 w-1.5 rounded-full shrink-0', config.dotClass)}
        aria-hidden="true"
      />
      {config.label}
    </span>
  )
}
