import { clsx } from 'clsx'

interface CardProps {
  title?: React.ReactNode
  /** Extra content rendered in the header row, aligned to the right */
  headerActions?: React.ReactNode
  footer?: React.ReactNode
  children: React.ReactNode
  className?: string
  /** Remove default padding from the body area */
  noPadding?: boolean
}

export default function Card({
  title,
  headerActions,
  footer,
  children,
  className,
  noPadding = false,
}: CardProps) {
  return (
    <div
      className={clsx(
        'bg-bg-elevated border border-border rounded-sm',
        'transition-colors duration-150',
        'hover:border-border-light',
        className,
      )}
    >
      {/* Header */}
      {(title || headerActions) && (
        <div className="flex items-center justify-between px-4 py-3 border-b border-border">
          {title && (
            <h3 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary">
              {title}
            </h3>
          )}
          {headerActions && (
            <div className="flex items-center gap-2">{headerActions}</div>
          )}
        </div>
      )}

      {/* Body */}
      <div className={clsx(!noPadding && 'p-4')}>{children}</div>

      {/* Footer */}
      {footer && (
        <div className="px-4 py-3 border-t border-border text-xs text-text-muted">
          {footer}
        </div>
      )}
    </div>
  )
}
