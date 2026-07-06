import { clsx } from 'clsx'

type BadgeVariant =
  | 'default'
  | 'success'
  | 'warning'
  | 'danger'
  | 'info'
  | 'stealth'
  | 'low'
  | 'medium'
  | 'high'
  | 'loud'
  | 'active'
  | 'dead'

interface BadgeProps {
  variant?: BadgeVariant
  size?: 'sm' | 'md'
  children: React.ReactNode
  className?: string
}

/**
 * Variants that map to CSS badge classes defined in index.css.
 * The others use inline Tailwind utilities.
 */
const cssClassVariants: Set<BadgeVariant> = new Set([
  'stealth',
  'low',
  'medium',
  'high',
  'loud',
  'active',
  'dead',
])

const tailwindVariantStyles: Record<string, string> = {
  default: 'bg-bg-surface text-text-secondary',
  success: 'bg-accent-green/12 text-accent-green',
  warning: 'bg-accent-amber/12 text-accent-amber',
  danger: 'bg-danger/12 text-danger',
  info: 'bg-accent-blue/12 text-accent-blue',
}

const sizeStyles: Record<NonNullable<BadgeProps['size']>, string> = {
  sm: 'px-1.5 py-px text-[0.625rem] leading-4',
  md: 'px-2 py-0.5 text-[0.6875rem] leading-4',
}

export default function Badge({
  variant = 'default',
  size = 'sm',
  children,
  className,
}: BadgeProps) {
  const useCssClass = cssClassVariants.has(variant)

  return (
    <span
      className={clsx(
        'inline-flex items-center font-mono font-semibold uppercase tracking-wider whitespace-nowrap rounded-sm',
        sizeStyles[size],
        useCssClass ? `badge-${variant}` : tailwindVariantStyles[variant],
        className,
      )}
    >
      {children}
    </span>
  )
}
