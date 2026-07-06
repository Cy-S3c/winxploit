import { useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Monitor,
  Server,
  Key,
  Package,
  Zap,
  Play,
  FileText,
  Activity,
  Clock,
} from 'lucide-react'
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
} from 'recharts'
import { useApp } from '@/context/AppContext'
import { Card, Badge, Button, DataTable } from '@/components/ui'
import type { Column } from '@/components/ui'
import SessionBadge from '@/components/shared/SessionBadge'
import OpsecBadge from '@/components/shared/OpsecBadge'
import type { SessionData } from '@/api/client'

/* ------------------------------------------------------------------ */
/*  Stat card                                                          */
/* ------------------------------------------------------------------ */

interface StatCardProps {
  label: string
  value: number
  icon: React.ReactNode
  accentClass: string
  glowClass: string
}

function StatCard({ label, value, icon, accentClass, glowClass }: StatCardProps) {
  return (
    <div className="bg-bg-elevated border border-border rounded-sm p-4 flex items-center gap-4 hover:border-border-light transition-colors">
      <div
        className={`h-10 w-10 rounded-sm flex items-center justify-center ${accentClass} bg-opacity-10 ${glowClass}`}
      >
        {icon}
      </div>
      <div>
        <p className="text-2xl font-mono font-bold text-text-bright">{value}</p>
        <p className="text-xs font-mono uppercase tracking-wider text-text-muted">
          {label}
        </p>
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/*  Kill chain                                                         */
/* ------------------------------------------------------------------ */

const KILL_CHAIN_STEPS = [
  { id: 'recon', label: 'Recon', active: true },
  { id: 'initial-access', label: 'Initial Access', active: true },
  { id: 'execution', label: 'Execution', active: false },
  { id: 'persistence', label: 'Persistence', active: false },
  { id: 'priv-esc', label: 'Priv Esc', active: false },
  { id: 'cred-access', label: 'Cred Access', active: false },
  { id: 'lateral', label: 'Lateral Movement', active: false },
] as const

/* ------------------------------------------------------------------ */
/*  Session activity sparkline data                                    */
/* ------------------------------------------------------------------ */

const SPARKLINE_DATA = [
  { time: '00:00', sessions: 2 },
  { time: '04:00', sessions: 1 },
  { time: '08:00', sessions: 4 },
  { time: '12:00', sessions: 7 },
  { time: '16:00', sessions: 5 },
  { time: '20:00', sessions: 8 },
  { time: '23:59', sessions: 6 },
]

/* ------------------------------------------------------------------ */
/*  Recent sessions table columns                                      */
/* ------------------------------------------------------------------ */

const sessionColumns: Column<SessionData & Record<string, unknown>>[] = [
  {
    key: 'id',
    label: 'ID',
    sortable: true,
    render: (v) => (
      <span className="font-mono text-accent-red">{String(v ?? '').slice(0, 8)}</span>
    ),
  },
  {
    key: 'hostname',
    label: 'Host',
    sortable: true,
    render: (_, row) => (
      <span className="text-text-bright">{String(row.hostname || row.host || '--')}</span>
    ),
  },
  {
    key: 'username',
    label: 'User',
    sortable: true,
  },
  {
    key: 'transport',
    label: 'Transport',
    sortable: true,
    render: (v) => (
      <Badge variant="info" size="sm">
        {String(v ?? '--').toUpperCase()}
      </Badge>
    ),
  },
  {
    key: 'status',
    label: 'Status',
    render: (v) => <SessionBadge status={String(v ?? 'unknown')} />,
  },
]

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

function formatEventTime(ts: unknown): string {
  if (!ts) return '--:--:--'
  const d = new Date(String(ts))
  if (isNaN(d.getTime())) return '--:--:--'
  return d.toLocaleTimeString('en-US', { hour12: false })
}

function eventTypeBadge(type: string): React.ReactNode {
  const normalized = type.replace(/^_/, '')
  const variantMap: Record<string, 'success' | 'danger' | 'warning' | 'info' | 'default'> = {
    session_opened: 'success',
    session_closed: 'danger',
    module_complete: 'success',
    module_error: 'danger',
    connected: 'success',
    disconnected: 'danger',
  }
  return (
    <Badge variant={variantMap[normalized] ?? 'default'} size="sm">
      {normalized}
    </Badge>
  )
}

/* ------------------------------------------------------------------ */
/*  Dashboard page                                                     */
/* ------------------------------------------------------------------ */

export default function Dashboard() {
  const { state } = useApp()
  const navigate = useNavigate()

  const recentSessions = useMemo(
    () =>
      [...state.sessions]
        .sort((a, b) => {
          const ta = a.created_at ? new Date(a.created_at).getTime() : 0
          const tb = b.created_at ? new Date(b.created_at).getTime() : 0
          return tb - ta
        })
        .slice(0, 5) as (SessionData & Record<string, unknown>)[],
    [state.sessions],
  )

  const recentEvents = useMemo(
    () => [...state.events].reverse().slice(0, 20),
    [state.events],
  )

  return (
    <div className="page-enter flex flex-col gap-6 p-6 overflow-y-auto h-full">
      {/* ---- Header ---- */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-mono font-bold uppercase tracking-wider text-text-bright">
            Dashboard
          </h1>
          <p className="text-xs text-text-muted font-mono mt-0.5">
            Workspace: {state.workspace} &middot; v{state.version}
          </p>
        </div>
        <OpsecBadge level={state.opsecLevel} />
      </div>

      {/* ---- Stat Cards ---- */}
      <div className="grid grid-cols-4 gap-4">
        <StatCard
          label="Active Sessions"
          value={state.sessionCount}
          icon={<Monitor className="h-5 w-5 text-accent-green" />}
          accentClass="bg-accent-green/10"
          glowClass="shadow-[0_0_12px_rgba(0,255,65,0.15)]"
        />
        <StatCard
          label="Hosts Discovered"
          value={state.hostCount}
          icon={<Server className="h-5 w-5 text-accent-blue" />}
          accentClass="bg-accent-blue/10"
          glowClass="shadow-[0_0_12px_rgba(0,180,216,0.15)]"
        />
        <StatCard
          label="Credentials"
          value={state.credentialCount}
          icon={<Key className="h-5 w-5 text-accent-amber" />}
          accentClass="bg-accent-amber/10"
          glowClass="shadow-[0_0_12px_rgba(255,182,39,0.15)]"
        />
        <StatCard
          label="Modules Loaded"
          value={state.moduleCount}
          icon={<Package className="h-5 w-5 text-accent-purple" />}
          accentClass="bg-accent-purple/10"
          glowClass="shadow-[0_0_12px_rgba(179,136,255,0.15)]"
        />
      </div>

      {/* ---- Main grid ---- */}
      <div className="grid grid-cols-3 gap-4 flex-1 min-h-0">
        {/* Left: Activity + Chart */}
        <div className="col-span-2 flex flex-col gap-4">
          {/* Session Activity Chart */}
          <Card title="Session Activity" className="shrink-0">
            <div className="h-40">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={SPARKLINE_DATA}>
                  <defs>
                    <linearGradient id="sessionGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ff143c" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#ff143c" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <XAxis
                    dataKey="time"
                    tick={{ fill: '#5c6370', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                    axisLine={{ stroke: '#1e2d3d' }}
                    tickLine={false}
                  />
                  <YAxis
                    tick={{ fill: '#5c6370', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                    axisLine={false}
                    tickLine={false}
                    width={30}
                  />
                  <Tooltip
                    contentStyle={{
                      background: '#151c25',
                      border: '1px solid #1e2d3d',
                      borderRadius: 2,
                      fontFamily: 'JetBrains Mono',
                      fontSize: 12,
                      color: '#c5c8c6',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="sessions"
                    stroke="#ff143c"
                    strokeWidth={2}
                    fill="url(#sessionGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Card>

          {/* Recent Sessions Table */}
          <Card
            title="Recent Sessions"
            headerActions={
              <Button
                size="sm"
                variant="ghost"
                onClick={() => navigate('/sessions')}
              >
                View All
              </Button>
            }
            noPadding
            className="flex-1 min-h-0 overflow-hidden"
          >
            <DataTable
              columns={sessionColumns}
              data={recentSessions}
              onRowClick={(row) => navigate(`/sessions?id=${row.id}`)}
              emptyMessage="No sessions yet. Start by creating a new session."
            />
          </Card>
        </div>

        {/* Right: Activity Feed + Kill Chain + Quick Actions */}
        <div className="flex flex-col gap-4">
          {/* Activity Feed */}
          <Card
            title="Activity Feed"
            headerActions={
              <Badge variant="default" size="sm">
                {recentEvents.length}
              </Badge>
            }
            noPadding
            className="flex-1 min-h-0 overflow-hidden"
          >
            <div className="overflow-y-auto max-h-64 divide-y divide-border">
              {recentEvents.length === 0 ? (
                <p className="text-text-muted text-xs font-mono p-4 text-center">
                  No events yet.
                </p>
              ) : (
                recentEvents.map((evt, i) => (
                  <div
                    key={`evt-${i}`}
                    className="flex items-start gap-2 px-3 py-2 hover:bg-bg-hover transition-colors"
                  >
                    <span className="text-[0.625rem] font-mono text-text-muted shrink-0 pt-0.5">
                      {formatEventTime(evt.timestamp ?? evt.time)}
                    </span>
                    {eventTypeBadge(String(evt.type ?? evt.name ?? 'event'))}
                    <span className="text-xs text-text-secondary truncate">
                      {String(evt.message ?? evt.detail ?? evt.type ?? '')}
                    </span>
                  </div>
                ))
              )}
            </div>
          </Card>

          {/* MITRE Kill Chain */}
          <Card title="MITRE ATT&CK Kill Chain">
            <div className="space-y-2">
              {KILL_CHAIN_STEPS.map((step) => (
                <div key={step.id} className="flex items-center gap-2">
                  <span className="text-[0.625rem] font-mono text-text-muted w-28 shrink-0 truncate uppercase">
                    {step.label}
                  </span>
                  <div className="flex-1 h-1.5 bg-bg-surface rounded-sm overflow-hidden">
                    <div
                      className={`h-full transition-all duration-500 rounded-sm ${
                        step.active
                          ? 'bg-accent-red shadow-[0_0_8px_rgba(255,20,60,0.4)]'
                          : 'bg-bg-surface'
                      }`}
                      style={{ width: step.active ? '100%' : '0%' }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </Card>

          {/* Quick Actions */}
          <Card title="Quick Actions">
            <div className="flex flex-col gap-2">
              <Button
                variant="primary"
                size="sm"
                icon={<Zap />}
                className="w-full justify-start"
                onClick={() => navigate('/sessions')}
              >
                New Session
              </Button>
              <Button
                variant="secondary"
                size="sm"
                icon={<Play />}
                className="w-full justify-start"
                onClick={() => navigate('/modules')}
              >
                Run Module
              </Button>
              <Button
                variant="secondary"
                size="sm"
                icon={<FileText />}
                className="w-full justify-start"
                onClick={() => navigate('/reports')}
              >
                Generate Report
              </Button>
            </div>
          </Card>
        </div>
      </div>
    </div>
  )
}
