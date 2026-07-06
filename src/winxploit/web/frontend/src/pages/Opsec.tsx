import { useState, useMemo, useCallback } from 'react'
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
  Eraser,
  AlertTriangle,
  Activity,
  Wrench,
  CheckCircle,
} from 'lucide-react'
import { useApp } from '@/context/AppContext'
import { Card, Badge, Button, DataTable, Modal } from '@/components/ui'
import type { Column } from '@/components/ui'
import OpsecBadge from '@/components/shared/OpsecBadge'

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

interface ArtifactEntry extends Record<string, unknown> {
  id: string
  type: string
  path: string
  host: string
  status: 'active' | 'cleaned'
  created: string
}

/* ------------------------------------------------------------------ */
/*  Profile metadata                                                   */
/* ------------------------------------------------------------------ */

interface ProfileMeta {
  key: string
  label: string
  description: string
  icon: React.ReactNode
  noise: number
}

const PROFILES: ProfileMeta[] = [
  {
    key: 'GHOST',
    label: 'Ghost',
    description: 'Maximum stealth. Minimal artifacts. Living off the land only.',
    icon: <ShieldCheck className="h-6 w-6 text-accent-green" />,
    noise: 10,
  },
  {
    key: 'PROFESSIONAL',
    label: 'Professional',
    description: 'Balanced approach. Careful artifact management.',
    icon: <Shield className="h-6 w-6 text-accent-blue" />,
    noise: 40,
  },
  {
    key: 'AGGRESSIVE',
    label: 'Aggressive',
    description: 'Speed over stealth. Accept higher detection risk.',
    icon: <ShieldAlert className="h-6 w-6 text-accent-amber" />,
    noise: 75,
  },
  {
    key: 'CTF',
    label: 'CTF',
    description: 'No restrictions. All techniques available.',
    icon: <ShieldOff className="h-6 w-6 text-accent-red" />,
    noise: 100,
  },
]

function getProfileMeta(level: string): ProfileMeta {
  return (
    PROFILES.find((p) => p.key === level.toUpperCase()) ?? {
      key: 'UNKNOWN',
      label: 'Unknown',
      description: 'Profile not set.',
      icon: <Shield className="h-6 w-6 text-text-muted" />,
      noise: 0,
    }
  )
}

/* ------------------------------------------------------------------ */
/*  Mock artifact data                                                 */
/* ------------------------------------------------------------------ */

const MOCK_ARTIFACTS: ArtifactEntry[] = [
  { id: '1', type: 'file', path: 'C:\\Windows\\Temp\\wx_payload.exe', host: 'DC01', status: 'active', created: '2026-02-18 09:14:22' },
  { id: '2', type: 'registry', path: 'HKLM\\SOFTWARE\\Microsoft\\Run\\wxpersist', host: 'WS03', status: 'active', created: '2026-02-18 08:47:11' },
  { id: '3', type: 'service', path: 'WxSvc (DisplayName: Windows Experience)', host: 'DC01', status: 'cleaned', created: '2026-02-17 22:31:05' },
  { id: '4', type: 'file', path: 'C:\\Users\\admin\\AppData\\Local\\Temp\\procdump.exe', host: 'WS01', status: 'active', created: '2026-02-18 10:02:58' },
  { id: '5', type: 'scheduled_task', path: '\\Microsoft\\Windows\\WxUpdate', host: 'WS03', status: 'cleaned', created: '2026-02-17 19:55:43' },
]

/* ------------------------------------------------------------------ */
/*  Noise level gauge                                                  */
/* ------------------------------------------------------------------ */

function NoiseLevelGauge({ percent }: { percent: number }) {
  const label =
    percent <= 20 ? 'Silent' : percent <= 50 ? 'Low' : percent <= 80 ? 'Elevated' : 'Loud'

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-xs font-mono">
        <span className="text-text-secondary uppercase tracking-wider">Noise Level</span>
        <span className="text-text-bright">{label} ({percent}%)</span>
      </div>
      <div className="relative h-3 rounded-sm overflow-hidden bg-bg-surface">
        {/* Gradient background */}
        <div
          className="absolute inset-0"
          style={{
            background: 'linear-gradient(90deg, #00ff41 0%, #ffb627 50%, #ff143c 100%)',
            opacity: 0.2,
          }}
        />
        {/* Filled portion */}
        <div
          className="absolute inset-y-0 left-0 transition-all duration-500"
          style={{
            width: `${percent}%`,
            background: 'linear-gradient(90deg, #00ff41 0%, #ffb627 50%, #ff143c 100%)',
            backgroundSize: `${(100 / percent) * 100}% 100%`,
          }}
        />
        {/* Marker */}
        <div
          className="absolute top-0 h-full w-0.5 bg-text-bright shadow-[0_0_6px_rgba(230,237,243,0.6)] transition-all duration-500"
          style={{ left: `${percent}%` }}
        />
      </div>
      <div className="flex justify-between text-[0.625rem] font-mono text-text-muted">
        <span>Silent</span>
        <span>Low</span>
        <span>Elevated</span>
        <span>Loud</span>
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/*  Opsec page                                                         */
/* ------------------------------------------------------------------ */

export default function Opsec() {
  const { state } = useApp()
  const [activeProfile, setActiveProfile] = useState<string>(state.opsecLevel)
  const [artifacts, setArtifacts] = useState<ArtifactEntry[]>(MOCK_ARTIFACTS)
  const [cleanupModalOpen, setCleanupModalOpen] = useState(false)

  const currentMeta = useMemo(() => getProfileMeta(activeProfile), [activeProfile])

  const activeArtifactCount = useMemo(
    () => artifacts.filter((a) => a.status === 'active').length,
    [artifacts],
  )

  const cleanedPercent = useMemo(() => {
    if (artifacts.length === 0) return 100
    const cleaned = artifacts.filter((a) => a.status === 'cleaned').length
    return Math.round((cleaned / artifacts.length) * 100)
  }, [artifacts])

  const detectionRisk = useMemo(() => {
    if (activeArtifactCount === 0) return 'Low'
    if (activeArtifactCount <= 2) return 'Medium'
    return 'High'
  }, [activeArtifactCount])

  const handleCleanArtifact = useCallback((id: string) => {
    setArtifacts((prev) =>
      prev.map((a) => (a.id === id ? { ...a, status: 'cleaned' as const } : a)),
    )
  }, [])

  const handleCleanupAll = useCallback(() => {
    setArtifacts((prev) => prev.map((a) => ({ ...a, status: 'cleaned' as const })))
    setCleanupModalOpen(false)
  }, [])

  /* ---- Table columns ---- */
  const artifactColumns: Column<ArtifactEntry>[] = useMemo(
    () => [
      {
        key: 'type',
        label: 'Type',
        sortable: true,
        render: (v) => (
          <Badge variant="info" size="sm">
            {String(v ?? '--').toUpperCase()}
          </Badge>
        ),
      },
      {
        key: 'path',
        label: 'Path',
        sortable: true,
        render: (v) => (
          <span className="font-mono text-xs text-text-bright">{String(v ?? '--')}</span>
        ),
      },
      {
        key: 'host',
        label: 'Host',
        sortable: true,
      },
      {
        key: 'status',
        label: 'Status',
        sortable: true,
        render: (v) =>
          v === 'active' ? (
            <Badge variant="success" size="sm">ACTIVE</Badge>
          ) : (
            <span className="text-text-muted text-xs font-mono uppercase">Cleaned</span>
          ),
      },
      {
        key: 'created',
        label: 'Created',
        sortable: true,
      },
      {
        key: 'id',
        label: 'Actions',
        render: (_, row) =>
          row.status === 'active' ? (
            <Button
              variant="ghost"
              size="sm"
              icon={<Eraser className="h-3.5 w-3.5" />}
              onClick={(e) => {
                e.stopPropagation()
                handleCleanArtifact(row.id)
              }}
            >
              Clean
            </Button>
          ) : (
            <span className="text-text-muted text-xs font-mono">--</span>
          ),
      },
    ],
    [handleCleanArtifact],
  )

  return (
    <div className="page-enter flex flex-col gap-6 p-6 overflow-y-auto h-full">
      {/* ---- Header ---- */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-mono font-bold uppercase tracking-wider text-text-bright">
            OPSEC Management
          </h1>
          <p className="text-xs text-text-muted font-mono mt-0.5">
            Operational security posture and artifact tracking
          </p>
        </div>
        <OpsecBadge level={activeProfile} />
      </div>

      {/* ---- Current Profile Card ---- */}
      <Card title="Current Profile">
        <div className="flex items-center gap-5">
          <div className="h-14 w-14 rounded-sm bg-bg-surface flex items-center justify-center shadow-[0_0_16px_rgba(255,20,60,0.1)]">
            {currentMeta.icon}
          </div>
          <div className="flex-1">
            <div className="flex items-center gap-3 mb-1">
              <span className="text-xl font-mono font-bold text-text-bright uppercase tracking-wider">
                {currentMeta.label}
              </span>
              <OpsecBadge level={activeProfile} />
            </div>
            <p className="text-sm text-text-secondary">{currentMeta.description}</p>
          </div>
        </div>
      </Card>

      {/* ---- Profile Switcher ---- */}
      <div>
        <h2 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary mb-3">
          Profile Switcher
        </h2>
        <div className="grid grid-cols-4 gap-4">
          {PROFILES.map((profile) => {
            const isActive = profile.key === activeProfile.toUpperCase()
            return (
              <button
                key={profile.key}
                onClick={() => setActiveProfile(profile.key)}
                className={`
                  bg-bg-elevated border rounded-sm p-4 text-left transition-all duration-200 cursor-pointer
                  ${isActive
                    ? 'border-accent-red shadow-[0_0_12px_rgba(255,20,60,0.25)]'
                    : 'border-border hover:border-border-light'
                  }
                `}
              >
                <div className="flex items-center gap-3 mb-2">
                  {profile.icon}
                  <span className="text-sm font-mono font-bold text-text-bright uppercase tracking-wider">
                    {profile.label}
                  </span>
                </div>
                <p className="text-xs text-text-muted leading-relaxed">{profile.description}</p>
              </button>
            )
          })}
        </div>
      </div>

      {/* ---- Noise Level Meter ---- */}
      <Card title="Noise Level">
        <NoiseLevelGauge percent={currentMeta.noise} />
      </Card>

      {/* ---- Risk Assessment Summary ---- */}
      <Card title="Risk Assessment">
        <div className="grid grid-cols-4 gap-4">
          <div className="bg-bg-surface rounded-sm p-3 text-center">
            <Activity className="h-5 w-5 text-accent-amber mx-auto mb-2" />
            <p className="text-xl font-mono font-bold text-text-bright">{activeArtifactCount}</p>
            <p className="text-[0.625rem] font-mono uppercase tracking-wider text-text-muted mt-1">
              Artifacts Active
            </p>
          </div>
          <div className="bg-bg-surface rounded-sm p-3 text-center">
            <AlertTriangle className="h-5 w-5 text-accent-red mx-auto mb-2" />
            <p className="text-xl font-mono font-bold text-text-bright">{detectionRisk}</p>
            <p className="text-[0.625rem] font-mono uppercase tracking-wider text-text-muted mt-1">
              Detection Risk
            </p>
          </div>
          <div className="bg-bg-surface rounded-sm p-3 text-center">
            <Wrench className="h-5 w-5 text-accent-blue mx-auto mb-2" />
            <p className="text-xl font-mono font-bold text-text-bright">
              {artifacts.length}
            </p>
            <p className="text-[0.625rem] font-mono uppercase tracking-wider text-text-muted mt-1">
              Tools Deployed
            </p>
          </div>
          <div className="bg-bg-surface rounded-sm p-3 text-center">
            <CheckCircle className="h-5 w-5 text-accent-green mx-auto mb-2" />
            <div className="mb-1">
              <span className="text-xl font-mono font-bold text-text-bright">{cleanedPercent}%</span>
            </div>
            <div className="h-1.5 bg-bg-tertiary rounded-sm overflow-hidden mx-2">
              <div
                className="h-full bg-accent-green transition-all duration-300 rounded-sm"
                style={{ width: `${cleanedPercent}%` }}
              />
            </div>
            <p className="text-[0.625rem] font-mono uppercase tracking-wider text-text-muted mt-1.5">
              Cleanup Status
            </p>
          </div>
        </div>
      </Card>

      {/* ---- Artifact Tracker Table ---- */}
      <Card
        title="Artifact Tracker"
        headerActions={
          <Button
            variant="danger"
            size="sm"
            icon={<Trash2 className="h-3.5 w-3.5" />}
            onClick={() => setCleanupModalOpen(true)}
            disabled={activeArtifactCount === 0}
          >
            Cleanup All
          </Button>
        }
        noPadding
      >
        <DataTable
          columns={artifactColumns}
          data={artifacts as (ArtifactEntry & Record<string, unknown>)[]}
          emptyMessage="No artifacts tracked."
        />
      </Card>

      {/* ---- Cleanup Confirmation Modal ---- */}
      <Modal
        isOpen={cleanupModalOpen}
        onClose={() => setCleanupModalOpen(false)}
        title="Confirm Cleanup"
        size="sm"
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setCleanupModalOpen(false)}>
              Cancel
            </Button>
            <Button variant="danger" size="sm" onClick={handleCleanupAll}>
              Cleanup All
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-sm text-text-primary">
            Are you sure you want to clean up all <strong>{activeArtifactCount}</strong> active
            artifacts? This will mark all artifacts as cleaned.
          </p>
          <p className="text-xs text-text-muted">
            This action simulates artifact removal on remote hosts.
          </p>
        </div>
      </Modal>
    </div>
  )
}
