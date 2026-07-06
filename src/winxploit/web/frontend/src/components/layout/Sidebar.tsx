import { useLocation, useNavigate } from 'react-router-dom'
import { useApp } from '@/context/AppContext'
import {
  LayoutDashboard,
  Terminal,
  Monitor,
  Server,
  Package,
  KeyRound,
  FolderOpen,
  GitBranch,
  Shield,
  FileText,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
  type LucideIcon,
} from 'lucide-react'

interface NavItem {
  label: string
  path: string
  icon: LucideIcon
}

interface NavGroup {
  title: string
  items: NavItem[]
}

const navGroups: NavGroup[] = [
  {
    title: 'Overview',
    items: [
      { label: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
      { label: 'Console', path: '/console', icon: Terminal },
    ],
  },
  {
    title: 'Operations',
    items: [
      { label: 'Sessions', path: '/sessions', icon: Monitor },
      { label: 'Hosts', path: '/hosts', icon: Server },
    ],
  },
  {
    title: 'Arsenal',
    items: [
      { label: 'Modules', path: '/modules', icon: Package },
      { label: 'Credentials', path: '/credentials', icon: KeyRound },
      { label: 'Loot', path: '/loot', icon: FolderOpen },
    ],
  },
  {
    title: 'Intelligence',
    items: [
      { label: 'Attack Graph', path: '/attack-graph', icon: GitBranch },
      { label: 'OPSEC', path: '/opsec', icon: Shield },
    ],
  },
  {
    title: 'Administration',
    items: [
      { label: 'Reports', path: '/reports', icon: FileText },
      { label: 'Settings', path: '/settings', icon: Settings },
    ],
  },
]

export default function Sidebar() {
  const { state, dispatch } = useApp()
  const location = useLocation()
  const navigate = useNavigate()
  const collapsed = state.sidebarCollapsed

  const handleNavClick = (path: string) => {
    navigate(path)
  }

  const toggleCollapse = () => {
    dispatch({ type: 'TOGGLE_SIDEBAR' })
  }

  return (
    <aside className={`sidebar ${collapsed ? 'collapsed' : ''}`}>
      {/* Logo section */}
      <div className="flex items-center gap-3 px-4 py-4 border-b border-border">
        <div className="shrink-0">
          <pre
            className="text-accent-red font-mono leading-none select-none"
            style={{ fontSize: '0.5rem' }}
          >
{`╦ ╦╔═╗
║║║╔╩╦╝
╚╩╝╚  `}
          </pre>
        </div>
        <div className="logo-text flex flex-col min-w-0">
          <span className="text-text-bright font-mono font-bold text-sm tracking-widest">
            WINXPLOIT
          </span>
          <span className="logo-version">
            <span className="inline-flex items-center rounded px-1.5 py-0.5 text-[0.625rem] font-mono font-medium bg-accent-red/15 text-accent-red">
              v{state.version}
            </span>
          </span>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto py-2">
        {navGroups.map((group, groupIdx) => (
          <div key={group.title}>
            {groupIdx > 0 && (
              <hr className="border-border mx-3 my-2" />
            )}
            {!collapsed && (
              <div className="px-4 py-1.5 text-text-muted text-[0.625rem] font-mono font-semibold uppercase tracking-wider">
                {group.title}
              </div>
            )}
            {group.items.map(item => {
              const isActive = location.pathname === item.path
              const Icon = item.icon
              return (
                <button
                  key={item.path}
                  onClick={() => handleNavClick(item.path)}
                  title={collapsed ? item.label : undefined}
                  className={`
                    w-full flex items-center gap-3 px-4 py-2 text-left text-sm
                    transition-colors duration-100
                    ${
                      isActive
                        ? 'bg-accent-red/12 text-accent-red border-r-2 border-accent-red'
                        : 'text-text-secondary hover:bg-bg-hover hover:text-text-primary border-r-2 border-transparent'
                    }
                    ${collapsed ? 'justify-center px-0' : ''}
                  `}
                >
                  <Icon
                    size={18}
                    className={`shrink-0 ${isActive ? 'text-accent-red' : ''}`}
                  />
                  <span className="nav-label truncate">{item.label}</span>
                </button>
              )
            })}
          </div>
        ))}
      </nav>

      {/* Collapse toggle */}
      <div className="border-t border-border">
        <button
          onClick={toggleCollapse}
          className="w-full flex items-center gap-3 px-4 py-2.5 text-text-muted hover:text-text-primary hover:bg-bg-hover transition-colors duration-100 text-sm"
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? (
            <PanelLeftOpen size={18} className="shrink-0 mx-auto" />
          ) : (
            <>
              <PanelLeftClose size={18} className="shrink-0" />
              <span className="nav-label truncate">Collapse</span>
            </>
          )}
        </button>
      </div>

      {/* Bottom status section */}
      <div className="border-t border-border px-4 py-3 flex items-center gap-2.5">
        <span
          className={`shrink-0 w-2 h-2 rounded-full ${
            state.connected ? 'bg-accent-green shadow-[0_0_6px_rgba(0,255,65,0.5)]' : 'bg-danger'
          }`}
          title={state.connected ? 'Connected' : 'Disconnected'}
        />
        <span className="sidebar-bottom-text text-text-secondary text-xs font-mono truncate">
          {state.workspace}
        </span>
      </div>
    </aside>
  )
}
