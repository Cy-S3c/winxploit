import { type ButtonHTMLAttributes, forwardRef } from 'react'
import { clsx } from 'clsx'
import Spinner from './Spinner'

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger'
type Size = 'sm' | 'md' | 'lg'

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant
  size?: Size
  loading?: boolean
  icon?: React.ReactNode
}

const variantStyles: Record<Variant, string> = {
  primary: [
    'bg-accent-red text-white',
    'hover:bg-accent-red-dim',
    'active:bg-accent-red/80',
    'disabled:bg-accent-red/30 disabled:text-white/50',
  ].join(' '),
  secondary: [
    'bg-transparent text-text-primary border border-border-light',
    'hover:bg-bg-hover hover:border-text-muted',
    'active:bg-bg-active',
    'disabled:border-border disabled:text-text-muted',
  ].join(' '),
  ghost: [
    'bg-transparent text-text-secondary',
    'hover:bg-bg-hover hover:text-text-primary',
    'active:bg-bg-active',
    'disabled:text-text-muted',
  ].join(' '),
  danger: [
    'bg-transparent text-accent-red border border-accent-red/30',
    'hover:bg-accent-red/10 hover:border-accent-red/50',
    'active:bg-accent-red/20',
    'disabled:text-accent-red/30 disabled:border-accent-red/10',
  ].join(' '),
}

const sizeStyles: Record<Size, string> = {
  sm: 'h-7 px-2.5 text-xs gap-1.5',
  md: 'h-8 px-3.5 text-sm gap-2',
  lg: 'h-10 px-5 text-sm gap-2.5',
}

const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      variant = 'secondary',
      size = 'md',
      loading = false,
      icon,
      disabled,
      className,
      children,
      ...rest
    },
    ref,
  ) => {
    const isDisabled = disabled || loading

    return (
      <button
        ref={ref}
        disabled={isDisabled}
        className={clsx(
          'inline-flex items-center justify-center font-mono font-medium',
          'transition-colors duration-150 cursor-pointer select-none',
          'disabled:cursor-not-allowed',
          variantStyles[variant],
          sizeStyles[size],
          className,
        )}
        {...rest}
      >
        {loading ? (
          <Spinner size="sm" />
        ) : icon ? (
          <span className="shrink-0 [&>svg]:h-4 [&>svg]:w-4">{icon}</span>
        ) : null}
        {children && <span>{children}</span>}
      </button>
    )
  },
)

Button.displayName = 'Button'

export default Button
