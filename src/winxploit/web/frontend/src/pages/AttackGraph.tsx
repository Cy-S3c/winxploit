import { useState, useMemo, useCallback, useEffect } from 'react'
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  Handle,
  Position,
  useReactFlow,
  ReactFlowProvider,
  type Node,
  type Edge,
  type NodeTypes,
  type NodeProps,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Maximize2, LayoutGrid, Network, X, Monitor, Key, Wifi } from 'lucide-react'
import api, { type HostData, type SessionData, type CredentialData } from '@/api/client'
import useApi from '@/hooks/useApi'
import { Button, Badge, Spinner } from '@/components/ui'

/* ===================================================================
   Custom Node Types
   =================================================================== */

interface HostNodeData {
  label: string
  hostname: string
  ip: string
  os: string
  status: string
  [key: string]: unknown
}

interface CredentialNodeData {
  label: string
  username: string
  domain: string
  type: string
  [key: string]: unknown
}

interface SessionNodeData {
  label: string
  sessionId: string
  transport: string
  status: string
  [key: string]: unknown
}

const STATUS_COLORS: Record<string, string> = {
  owned: '#00ff41',
  reachable: '#ffb627',
  target: '#ff143c',
  enumerated: '#5c6370',
  active: '#00ff41',
  dead: '#ff4444',
}

function getStatusColor(status: string): string {
  return STATUS_COLORS[status.toLowerCase()] ?? '#5c6370'
}

function HostNode({ data, selected }: NodeProps<Node<HostNodeData>>) {
  const borderColor = getStatusColor(data.status ?? 'enumerated')

  return (
    <div
      className="bg-bg-elevated px-4 py-3 min-w-[160px] rounded-sm"
      style={{
        border: `2px solid ${borderColor}`,
        boxShadow: selected ? `0 0 12px ${borderColor}40` : 'none',
      }}
    >
      <Handle type="target" position={Position.Top} className="!bg-border-light !w-2 !h-2" />
      <Handle type="source" position={Position.Bottom} className="!bg-border-light !w-2 !h-2" />

      <div className="flex items-center gap-2 mb-1">
        <Monitor className="h-3.5 w-3.5 shrink-0" style={{ color: borderColor }} />
        <span className="text-xs font-mono font-semibold text-text-bright truncate">
          {data.hostname || data.ip}
        </span>
      </div>
      {data.hostname && data.ip && (
        <span className="text-[0.625rem] font-mono text-text-muted block">{data.ip}</span>
      )}
      {data.os && (
        <span className="text-[0.625rem] font-mono text-text-muted block truncate mt-0.5">
          {data.os}
        </span>
      )}
    </div>
  )
}

function CredentialNode({ data, selected }: NodeProps<Node<CredentialNodeData>>) {
  return (
    <div
      className="bg-bg-elevated min-w-[140px]"
      style={{
        transform: 'rotate(0deg)',
        border: `2px solid ${selected ? '#b388ff' : '#5c6370'}`,
        borderRadius: '2px',
        clipPath: 'polygon(50% 0%, 100% 50%, 50% 100%, 0% 50%)',
        padding: '24px 16px',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
      }}
    >
      <Handle type="target" position={Position.Left} className="!bg-accent-purple !w-2 !h-2" />
      <Handle type="source" position={Position.Right} className="!bg-accent-purple !w-2 !h-2" />

      <Key className="h-3.5 w-3.5 text-accent-purple mb-1" />
      <span className="text-[0.625rem] font-mono font-semibold text-text-bright text-center whitespace-nowrap">
        {data.username}
        {data.domain ? `@${data.domain}` : ''}
      </span>
      <span className="text-[0.5625rem] font-mono text-accent-purple uppercase mt-0.5">
        {data.type}
      </span>
    </div>
  )
}

function SessionNode({ data, selected }: NodeProps<Node<SessionNodeData>>) {
  const color = getStatusColor(data.status ?? 'active')

  return (
    <div
      className="bg-bg-elevated px-3 py-2.5 min-w-[120px]"
      style={{
        border: `2px solid ${selected ? color : '#2a3a4a'}`,
        boxShadow: selected ? `0 0 10px ${color}30` : 'none',
      }}
    >
      <Handle type="target" position={Position.Left} className="!bg-border-light !w-2 !h-2" />
      <Handle type="source" position={Position.Right} className="!bg-border-light !w-2 !h-2" />

      <div className="flex items-center gap-2 mb-1">
        <Wifi className="h-3 w-3 shrink-0" style={{ color }} />
        <span className="text-[0.625rem] font-mono font-semibold text-text-bright">
          {data.sessionId.slice(0, 8)}
        </span>
      </div>
      <span className="text-[0.5625rem] font-mono text-text-muted uppercase">
        {data.transport}
      </span>
    </div>
  )
}

const nodeTypes: NodeTypes = {
  hostNode: HostNode,
  credentialNode: CredentialNode,
  sessionNode: SessionNode,
}

/* ===================================================================
   Graph Builder
   =================================================================== */

function buildGraph(
  hosts: HostData[],
  sessions: SessionData[],
  credentials: CredentialData[],
): { nodes: Node[]; edges: Edge[] } {
  const nodes: Node[] = []
  const edges: Edge[] = []
  const hostIdSet = new Set(hosts.map((h) => h.id))

  // Grid layout constants
  const HOST_COL_WIDTH = 260
  const HOST_ROW_HEIGHT = 120
  const COLS = Math.max(3, Math.ceil(Math.sqrt(hosts.length)))

  // Place host nodes in a grid
  hosts.forEach((host, idx) => {
    const col = idx % COLS
    const row = Math.floor(idx / COLS)

    const hasActiveSession = sessions.some(
      (s) => (s.host === host.ip || s.hostname === host.hostname) && s.status?.toLowerCase() === 'active',
    )
    const status = hasActiveSession ? 'owned' : (host.status ?? 'enumerated')

    nodes.push({
      id: `host-${host.id}`,
      type: 'hostNode',
      position: { x: col * HOST_COL_WIDTH + 80, y: row * HOST_ROW_HEIGHT + 80 },
      data: {
        label: host.hostname ?? host.ip,
        hostname: host.hostname ?? '',
        ip: host.ip,
        os: host.os ?? '',
        status,
      },
    })
  })

  // Place session nodes offset to the right and below hosts
  const sessionStartY = (Math.ceil(hosts.length / COLS) + 1) * HOST_ROW_HEIGHT
  sessions.forEach((session, idx) => {
    const col = idx % COLS
    const row = Math.floor(idx / COLS)

    nodes.push({
      id: `session-${session.id}`,
      type: 'sessionNode',
      position: { x: col * 200 + 120, y: sessionStartY + row * 100 },
      data: {
        label: session.id.slice(0, 8),
        sessionId: session.id,
        transport: session.transport ?? session.type ?? 'unknown',
        status: session.status ?? 'active',
      },
    })

    // Connect session to its host
    const matchedHost = hosts.find(
      (h) => h.ip === session.host || h.hostname === session.hostname,
    )
    if (matchedHost) {
      edges.push({
        id: `edge-session-${session.id}-host-${matchedHost.id}`,
        source: `host-${matchedHost.id}`,
        target: `session-${session.id}`,
        type: 'default',
        style: { stroke: '#00ff41', strokeWidth: 2 },
        animated: session.status?.toLowerCase() === 'active',
      })
    }
  })

  // Place credential nodes offset to the left
  const credStartY = sessionStartY + (Math.ceil(sessions.length / COLS) + 1) * 100
  credentials.forEach((cred, idx) => {
    const col = idx % COLS
    const row = Math.floor(idx / COLS)

    nodes.push({
      id: `cred-${cred.id}`,
      type: 'credentialNode',
      position: { x: col * 220 + 60, y: credStartY + row * 140 },
      data: {
        label: cred.username,
        username: cred.username,
        domain: cred.domain ?? '',
        type: cred.type,
      },
    })

    // Connect credential to its host if applicable
    if (cred.host) {
      const matchedHost = hosts.find((h) => h.ip === cred.host || h.hostname === cred.host)
      if (matchedHost) {
        edges.push({
          id: `edge-cred-${cred.id}-host-${matchedHost.id}`,
          source: `cred-${cred.id}`,
          target: `host-${matchedHost.id}`,
          type: 'default',
          style: { stroke: '#ffb627', strokeWidth: 1.5, strokeDasharray: '6 3' },
        })
      }
    }
  })

  // Connect hosts that share sessions or credentials (lateral movement potential)
  const hostByIp = new Map(hosts.map((h) => [h.ip, h]))
  const hostByName = new Map(hosts.filter((h) => h.hostname).map((h) => [h.hostname!, h]))

  const credHostMap = new Map<string, Set<string>>()
  for (const cred of credentials) {
    if (!credHostMap.has(cred.username)) {
      credHostMap.set(cred.username, new Set())
    }
    if (cred.host) {
      credHostMap.get(cred.username)!.add(cred.host)
    }
  }

  // Add lateral edges where same credential exists on multiple hosts
  for (const [, hostSet] of credHostMap) {
    const hostArr = Array.from(hostSet)
    for (let i = 0; i < hostArr.length; i++) {
      for (let j = i + 1; j < hostArr.length; j++) {
        const h1 = hostByIp.get(hostArr[i]) ?? hostByName.get(hostArr[i])
        const h2 = hostByIp.get(hostArr[j]) ?? hostByName.get(hostArr[j])
        if (h1 && h2) {
          const edgeId = `edge-lateral-${h1.id}-${h2.id}`
          if (!edges.find((e) => e.id === edgeId)) {
            edges.push({
              id: edgeId,
              source: `host-${h1.id}`,
              target: `host-${h2.id}`,
              type: 'default',
              style: { stroke: '#ffb627', strokeWidth: 1, strokeDasharray: '4 4' },
              label: 'lateral',
              labelStyle: { fill: '#ffb627', fontSize: 10, fontFamily: 'monospace' },
            })
          }
        }
      }
    }
  }

  return { nodes, edges }
}

/* ===================================================================
   Detail Panel
   =================================================================== */

interface DetailPanelProps {
  node: Node | null
  onClose: () => void
}

function DetailPanel({ node, onClose }: DetailPanelProps) {
  if (!node) return null

  const data = node.data as Record<string, unknown>

  return (
    <div className="w-72 shrink-0 bg-bg-secondary border-l border-border overflow-y-auto flex flex-col">
      <div className="flex items-center justify-between px-4 py-3 border-b border-border">
        <h3 className="text-xs font-mono font-semibold uppercase tracking-wider text-text-secondary">
          {node.type === 'hostNode' ? 'Host' : node.type === 'credentialNode' ? 'Credential' : 'Session'}
        </h3>
        <button
          onClick={onClose}
          className="text-text-muted hover:text-text-primary transition-colors cursor-pointer"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="p-4 flex flex-col gap-3 text-sm">
        {node.type === 'hostNode' && (
          <>
            <DetailField label="Hostname" value={String(data.hostname || '--')} />
            <DetailField label="IP" value={String(data.ip || '--')} />
            <DetailField label="OS" value={String(data.os || '--')} />
            <DetailField label="Status" value={String(data.status || '--')} />
          </>
        )}
        {node.type === 'credentialNode' && (
          <>
            <DetailField label="Username" value={String(data.username || '--')} />
            <DetailField label="Domain" value={String(data.domain || '--')} />
            <DetailField label="Type" value={String(data.type || '--')} />
          </>
        )}
        {node.type === 'sessionNode' && (
          <>
            <DetailField label="Session ID" value={String(data.sessionId || '--')} />
            <DetailField label="Transport" value={String(data.transport || '--')} />
            <DetailField label="Status" value={String(data.status || '--')} />
          </>
        )}
      </div>
    </div>
  )
}

function DetailField({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-col gap-0.5">
      <span className="text-[0.625rem] font-mono text-text-muted uppercase tracking-wider">{label}</span>
      <span className="text-text-primary font-mono text-xs break-all">{value}</span>
    </div>
  )
}

/* ===================================================================
   Inner Flow (needs ReactFlowProvider above)
   =================================================================== */

interface AttackGraphInnerProps {
  hosts: HostData[]
  sessions: SessionData[]
  credentials: CredentialData[]
}

function AttackGraphInner({ hosts, sessions, credentials }: AttackGraphInnerProps) {
  const { fitView, zoomIn, zoomOut } = useReactFlow()
  const [selectedNode, setSelectedNode] = useState<Node | null>(null)

  const { nodes: initialNodes, edges: initialEdges } = useMemo(
    () => buildGraph(hosts, sessions, credentials),
    [hosts, sessions, credentials],
  )

  const [nodes, setNodes] = useState<Node[]>(initialNodes)
  const [edges, setEdges] = useState<Edge[]>(initialEdges)

  useEffect(() => {
    setNodes(initialNodes)
    setEdges(initialEdges)
  }, [initialNodes, initialEdges])

  const handleFitView = useCallback(() => {
    fitView({ padding: 0.2, duration: 300 })
  }, [fitView])

  const handleAutoLayout = useCallback(() => {
    // Re-apply the grid layout with slight jitter for visual distinction
    const { nodes: fresh, edges: freshEdges } = buildGraph(hosts, sessions, credentials)
    setNodes(fresh)
    setEdges(freshEdges)
    setTimeout(() => fitView({ padding: 0.2, duration: 300 }), 50)
  }, [hosts, sessions, credentials, fitView])

  const handleNodeClick = useCallback((_event: React.MouseEvent, node: Node) => {
    setSelectedNode(node)
  }, [])

  const handlePaneClick = useCallback(() => {
    setSelectedNode(null)
  }, [])

  const isEmpty = nodes.length === 0

  if (isEmpty) {
    return (
      <div className="flex-1 flex flex-col items-center justify-center gap-4 bg-bg-primary">
        <Network className="h-16 w-16 text-text-muted" />
        <p className="text-sm font-mono text-text-muted text-center max-w-md leading-relaxed">
          No attack graph data. Discover hosts and establish sessions to build the graph.
        </p>
      </div>
    )
  }

  return (
    <div className="flex-1 flex overflow-hidden">
      <div className="flex-1 relative">
        {/* Toolbar */}
        <div className="absolute top-3 left-3 z-10 flex items-center gap-2">
          <Button variant="secondary" size="sm" icon={<Maximize2 className="h-4 w-4" />} onClick={handleFitView}>
            Fit View
          </Button>
          <Button variant="secondary" size="sm" icon={<LayoutGrid className="h-4 w-4" />} onClick={handleAutoLayout}>
            Auto Layout
          </Button>
        </div>

        {/* Legend */}
        <div className="absolute top-3 right-3 z-10 bg-bg-elevated/90 border border-border px-3 py-2 flex flex-col gap-1.5">
          <span className="text-[0.5625rem] font-mono text-text-muted uppercase tracking-wider mb-0.5">Legend</span>
          <LegendItem color="#00ff41" label="Owned" solid />
          <LegendItem color="#ffb627" label="Reachable" solid />
          <LegendItem color="#ff143c" label="Target" solid />
          <LegendItem color="#5c6370" label="Enumerated" solid />
          <LegendItem color="#00ff41" label="Confirmed" solid />
          <LegendItem color="#ffb627" label="Potential" dashed />
        </div>

        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          onNodeClick={handleNodeClick}
          onPaneClick={handlePaneClick}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          style={{ background: '#0a0e14' }}
          minZoom={0.2}
          maxZoom={3}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#1e2d3d" gap={24} size={1} />
          <Controls
            showInteractive={false}
            className="!bg-bg-elevated !border-border !shadow-lg [&>button]:!bg-bg-elevated [&>button]:!border-border [&>button]:!text-text-primary [&>button:hover]:!bg-bg-hover"
          />
          <MiniMap
            nodeColor={(node) => {
              if (node.type === 'hostNode') return getStatusColor((node.data as HostNodeData).status ?? 'enumerated')
              if (node.type === 'credentialNode') return '#b388ff'
              if (node.type === 'sessionNode') return getStatusColor((node.data as SessionNodeData).status ?? 'active')
              return '#5c6370'
            }}
            maskColor="rgba(10, 14, 20, 0.8)"
            style={{ background: '#0d1117', border: '1px solid #1e2d3d' }}
            pannable
            zoomable
          />
        </ReactFlow>
      </div>

      {/* Detail Panel */}
      {selectedNode && (
        <DetailPanel node={selectedNode} onClose={() => setSelectedNode(null)} />
      )}
    </div>
  )
}

function LegendItem({ color, label, solid, dashed }: { color: string; label: string; solid?: boolean; dashed?: boolean }) {
  return (
    <div className="flex items-center gap-2">
      <div
        className="w-4 h-0.5"
        style={{
          backgroundColor: solid ? color : 'transparent',
          borderTop: dashed ? `2px dashed ${color}` : 'none',
        }}
      />
      <span className="text-[0.5625rem] font-mono text-text-secondary">{label}</span>
    </div>
  )
}

/* ===================================================================
   Main Page
   =================================================================== */

export default function AttackGraph() {
  const { data: hosts, loading: hostsLoading } = useApi<HostData[]>(
    () => api.getHosts(),
    [],
  )
  const { data: sessions, loading: sessionsLoading } = useApi<SessionData[]>(
    () => api.getSessions(),
    [],
  )
  const { data: credentials, loading: credsLoading } = useApi<CredentialData[]>(
    () => api.getCredentials(),
    [],
  )

  const loading = hostsLoading || sessionsLoading || credsLoading

  return (
    <div className="page-enter flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-6 py-3 border-b border-border shrink-0">
        <div className="flex items-center gap-3">
          <Network className="h-5 w-5 text-accent-red" />
          <h1 className="text-base font-mono font-semibold uppercase tracking-wider text-text-bright">
            Attack Graph
          </h1>
          {hosts && sessions && (
            <div className="flex items-center gap-2">
              <Badge variant="default" size="sm">{hosts.length} hosts</Badge>
              <Badge variant="success" size="sm">{sessions.length} sessions</Badge>
              {credentials && (
                <Badge variant="warning" size="sm">{credentials.length} creds</Badge>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Canvas */}
      {loading ? (
        <div className="flex-1 flex items-center justify-center gap-3 bg-bg-primary">
          <Spinner size="md" />
          <span className="text-text-muted text-sm font-mono">Building attack graph...</span>
        </div>
      ) : (
        <ReactFlowProvider>
          <AttackGraphInner
            hosts={hosts ?? []}
            sessions={sessions ?? []}
            credentials={credentials ?? []}
          />
        </ReactFlowProvider>
      )}
    </div>
  )
}
