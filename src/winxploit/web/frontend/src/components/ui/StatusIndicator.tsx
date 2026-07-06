import { clsx } from 'clsx'

type Status = 'connected' | 'disconnected' | 'warning' | 'unknown'

interface StatusIndicatorProps {
  status: Status
  label?: string
  size?: 'sm' | 'md'
  className?: string
}

const dotColorMap: Record<Status, string> = {
  connected: 'bg-accent-green shadow-[0_0_6px_rgba(0,255,65,0.5)]',
  disconnected: 'bg-accent-red shadow-[0_0_6px_rgba(255,20,60,0.5)]',
  warning: 'bg-accent-amber shadow-[0_0_6px_rgba(255,182,39,0.5)]',
  unknown: 'bg-text-muted',
}

const dotSizeMap: Record<NonNullable<StatusIndicatorProps['size']>, string> = {
  sm: 'h-2 w-2',
  md: 'h-2.5 w-2.5',
}

export default function StatusIndicator({
  status,
  label,
  size = 'sm',
  className,
}: StatusIndicatorProps) {
  return (
    <span className={clsx('inline-flex items-center gap-1.5', className)}>
      <span
        className={clsx(
          'rounded-full shrink-0',
          dotSizeMap[size],
          dotColorMap[status],
        )}
      />
      {label && (
        <span className="text-xs text-text-secondary font-mono uppercase tracking-wide">
          {label}
        </span>
      )}
    </span>
  )
}
