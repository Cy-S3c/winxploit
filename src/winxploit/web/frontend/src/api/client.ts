export class APIError extends Error {
  status: number
  body: string
  path: string

  constructor(status: number, body: string, path: string) {
    super(`API Error ${status}: ${body}`)
    this.name = 'APIError'
    this.status = status
    this.body = body
    this.path = path
  }

  get isAuth(): boolean {
    return this.status === 401 || this.status === 403
  }

  get detail(): string {
    try {
      const parsed = JSON.parse(this.body)
      return parsed.detail || parsed.message || parsed.error || this.body
    } catch {
      return this.body
    }
  }
}

class WinxploitAPI {
  private base: string
  private token: string

  constructor(baseUrl = '') {
    this.base = baseUrl || window.location.origin
    this.token = localStorage.getItem('wx_api_key') || import.meta.env.VITE_WX_API_KEY || ''
  }

  setToken(token: string) {
    this.token = token
    localStorage.setItem('wx_api_key', token)
  }

  clearToken() {
    this.token = ''
    localStorage.removeItem('wx_api_key')
  }

  getToken(): string {
    return this.token
  }

  async request<T = unknown>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    }
    if (this.token) {
      headers['X-API-Key'] = this.token
    }

    const opts: RequestInit = { method, headers, signal }
    if (body !== undefined && body !== null && method !== 'GET' && method !== 'HEAD') {
      opts.body = JSON.stringify(body)
    }

    const url = path.startsWith('http') ? path : `${this.base}${path}`
    const resp = await fetch(url, opts)

    if (!resp.ok) {
      const errBody = await resp.text()
      throw new APIError(resp.status, errBody, path)
    }
    if (resp.status === 204) return null as T
    const ct = resp.headers.get('content-type') || ''
    if (ct.includes('application/json')) return resp.json()
    return (await resp.text()) as T
  }

  // Health
  getHealth() { return this.request('GET', '/health') }
  getStatus() { return this.request<FrameworkStatus>('GET', '/api/v1/status') }

  // Sessions
  getSessions() { return this.request<SessionData[]>('GET', '/api/v1/sessions') }
  getSession(id: string) { return this.request<SessionData>('GET', `/api/v1/sessions/${id}`) }
  createSession(data: Record<string, unknown>) { return this.request('POST', '/api/v1/sessions', data) }
  executeCommand(sessionId: string, command: string, timeout = 30) {
    return this.request<CommandResult>('POST', `/api/v1/sessions/${sessionId}/execute`, { command, timeout })
  }
  killSession(id: string) { return this.request('DELETE', `/api/v1/sessions/${id}`) }

  // Hosts
  getHosts() { return this.request<HostData[]>('GET', '/api/v1/hosts') }
  getHost(id: string) { return this.request<HostData>('GET', `/api/v1/hosts/${id}`) }
  createHost(data: Record<string, unknown>) { return this.request('POST', '/api/v1/hosts', data) }
  updateHost(id: string, data: Record<string, unknown>) { return this.request('PUT', `/api/v1/hosts/${id}`, data) }
  deleteHost(id: string) { return this.request('DELETE', `/api/v1/hosts/${id}`) }

  // Modules
  getModules(category?: string) {
    const params = new URLSearchParams({ limit: '500' })
    if (category) params.set('category', category)
    return this.request<ModuleData[]>('GET', `/api/v1/modules?${params}`)
  }
  getModule(path: string) { return this.request<ModuleData>('GET', `/api/v1/modules/${path}/info`) }
  runModule(path: string, options: Record<string, unknown> = {}) {
    return this.request('POST', `/api/v1/modules/${path}/run`, options)
  }
  checkModule(path: string, options: Record<string, unknown> = {}) {
    return this.request('POST', `/api/v1/modules/${path}/check`, options)
  }

  // Credentials
  getCredentials() { return this.request<CredentialData[]>('GET', '/api/v1/credentials') }
  getCredential(id: string) { return this.request<CredentialData>('GET', `/api/v1/credentials/${id}`) }
  createCredential(data: Record<string, unknown>) { return this.request('POST', '/api/v1/credentials', data) }
  deleteCredential(id: string) { return this.request('DELETE', `/api/v1/credentials/${id}`) }

  // Loot
  getLoot() { return this.request<LootData[]>('GET', '/api/v1/loot') }
  getLootItem(id: string) { return this.request<LootData>('GET', `/api/v1/loot/${id}`) }
  createLoot(data: Record<string, unknown>) { return this.request('POST', '/api/v1/loot', data) }
  deleteLoot(id: string) { return this.request('DELETE', `/api/v1/loot/${id}`) }

  // Reports
  getReports() { return this.request<ReportData[]>('GET', '/api/v1/reports') }
  generateReport(data: Record<string, unknown>) {
    const format = (data.format as string) || 'html'
    return this.request('POST', `/api/v1/reports/${format}`, data)
  }
  downloadReport(reportId: string) {
    return this.request<string>('GET', `/api/v1/reports/${reportId}/download`)
  }

  // Workspaces
  getWorkspaces() { return this.request<WorkspaceData[]>('GET', '/api/v1/workspaces') }
  createWorkspace(data: Record<string, unknown>) { return this.request('POST', '/api/v1/workspaces', data) }
  switchWorkspace(name: string) {
    return this.request('PUT', `/api/v1/workspaces/${encodeURIComponent(name)}/activate`)
  }
  deleteWorkspace(name: string) {
    return this.request('DELETE', `/api/v1/workspaces/${encodeURIComponent(name)}`)
  }
}

// Types
export interface FrameworkStatus {
  sessions?: number | { active?: number; total?: number }
  hosts?: number
  modules?: number
  credentials?: number
  opsec_level?: string
  workspace?: string
  version?: string
}

export interface SessionData {
  id: string
  host?: string
  hostname?: string
  user_context?: string
  username?: string
  transport?: string
  type?: string
  integrity_level?: string
  status?: string
  os?: string
  arch?: string
  os_info?: Record<string, unknown>
  created_at?: string
  last_active?: string
  last_seen?: string
  credential_id?: number
  tags?: string[]
  privileges?: string[]
}

export interface CommandResult {
  stdout?: string
  stderr?: string
  return_code?: number
}

export interface HostData {
  id: string
  ip: string
  hostname?: string
  os?: string
  arch?: string
  domain?: string
  status?: string
  services?: ServiceData[]
  created_at?: string
}

export interface ServiceData {
  name: string
  port?: number
  state?: string
  version?: string
}

export interface ModuleData {
  path: string
  name: string
  description: string
  category?: string
  opsec_rating?: string
  reliability?: string
  mitre_ids?: string[]
  options?: ModuleOption[]
  author?: string
}

export interface ModuleOption {
  name: string
  description: string
  type: string
  required: boolean
  default?: string
  choices?: string[]
  current?: string
}

export interface CredentialData {
  id: string
  username: string
  domain?: string
  type: string
  secret?: string
  source?: string
  host?: string
  created_at?: string
  verified?: boolean
}

export interface LootData {
  id: string
  name: string
  type: string
  host?: string
  path?: string
  size?: number
  content?: string
  created_at?: string
}

export interface ReportData {
  id: string
  name: string
  format: string
  path?: string
  created_at?: string
  status?: string
}

export interface WorkspaceData {
  name: string
  active?: boolean
  created_at?: string
  db_path?: string
}

export const api = new WinxploitAPI()
export default api
