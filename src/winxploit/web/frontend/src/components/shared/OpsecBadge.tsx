import { clsx } from 'clsx'

interface OpsecBadgeProps {
  level: string
  className?: string
}

interface OpsecConfig {
  badgeClass: string
  label: string
}

const LEVEL_MAP: Record<string, OpsecConfig> = {
  GHOST: { badgeClass: 'badge-stealth', label: 'GHOST' },
  STEALTH: { badgeClass: 'badge-stealth', label: 'STEALTH' },
  PROFESSIONAL: { badgeClass: 'badge-medium', label: 'PROFESSIONAL' },
  MODERATE: { badgeClass: 'badge-medium', label: 'MODERATE' },
  AGGRESSIVE: { badgeClass: 'badge-high', label: 'AGGRESSIVE' },
  CTF: { badgeClass: 'badge-loud', label: 'CTF' },
  LOUD: { badgeClass: 'badge-loud', label: 'LOUD' },
}

function resolveOpsec(level: string): OpsecConfig {
  const normalized = level.toUpperCase().trim()
  return LEVEL_MAP[normalized] ?? { badgeClass: 'badge-medium', label: normalized || 'UNKNOWN' }
}

export default function OpsecBadge({ level, className }: OpsecBadgeProps) {
  const config = resolveOpsec(level)

  return (
    <span
      className={clsx(
        'inline-flex items-center px-2 py-0.5 text-[0.625rem] font-mono font-bold tracking-widest uppercase rounded-sm',
        config.badgeClass,
        className,
      )}
      title={`OPSEC: ${config.label}`}
    >
      {config.label}
    </span>
  )
}
