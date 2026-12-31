import {
  Activity,
  AlertTriangle,
  Cpu,
  Database,
  HardDrive,
  KeyRound,
  MemoryStick,
  Network,
  ServerOff,
  Unplug,
  UserRoundX,
  CheckCircle2,
} from 'lucide-react'

export type Scope = 'lab' | 'agents'
export const pages = [
  'Overview',
  'Incidents',
  'Infrastructure',
  'Log explorer',
  'Dependency map',
  'Simulations',
  'AI reports',
  'Settings',
] as const
export type Page = (typeof pages)[number]
export type Status = 'Open' | 'Investigating' | 'Resolved'
export const levels = ['Critical', 'High', 'Medium', 'Low'] as const
export type Level = (typeof levels)[number]
export type Metric = { cpu: number; memory: number; disk: number; network: number }
export type MemoryFinding = {
  ts: number
  high: boolean
  percent: number
  total_mib: number
  available_mib: number
  apps: { name: string; count: number; mib: number }[]
  title: string
  summary: string
  steps: string[]
  trend: { seconds: number; delta_mib: number } | null
  wsl: { total_mib: number; available_mib: number; cache_mib: number; inactive_mib: number } | null
}
export type WindowsChannel = 'security' | 'defender' | 'system' | 'tasks'
export type WindowsFeed = {
  state: 'connected' | 'denied' | 'error' | 'stale' | 'partial'
  checked: number
  visible: number | null
  count: number
}
export type Host = {
  name: string
  platform: string
  seen: number
  online: boolean
  sample: Metric | null
  memory?: MemoryFinding
  windows?: Partial<Record<WindowsChannel, WindowsFeed>>
  investigation?: {
    checked: number
    state: string
    scanned?: number
    fresh: boolean
    dropped?: number
    total: number
    images: ProgramImage[]
    recent: { id: number; ts: number; message: string }[]
  }
  behavior?: {
    state: 'connected' | 'stale' | 'error' | 'waiting' | 'sampled'
    checked: number
    scan_state: 'connected' | 'partial' | 'error' | 'waiting' | 'stale'
    scanned: number
    tasks: number
    startup: number
    programs: number
    dropped: number
    scripts: { ref: string; source: string; app: string; mode: string; enabled: boolean }[]
    recent: { id: number; ts: number; message: string; anomaly: boolean }[]
  }
  dependencies: string[]
  baseline?: { minimum: number; samples: number; trained_on: number; features: string[] }
}
export type ProgramImage = {
  app: string
  location: string
  signature: string
  sha256: string | null
  count: number
  ram: number
  tcp: number | null
  cpu: number | null
  risk?: string | null
}
export type Incident = {
  id: number
  ts: number
  updated: number
  status: Status
  severity: Level
  title: string
  kind: string
  host: string
  evidence: string
  action: string
  memory?: MemoryFinding
  affected: string[]
  history: { ts: number; status: Status; note: string }[]
}
export type Point = { system: number; security: number; anomalies: number; incidents: number; cpu: number }
export type Trial = {
  id: number
  ts: number
  scenario: string
  expected: number
  detected: number
  false_positives: number
  events: number
  duration_ms: number
  incidents: number[]
}
export type Log = {
  id: number
  ts: number
  kind: string
  host: string
  message: string
  count: number
  source?: string
  anomaly: boolean
}
export type Data = {
  now: number
  hours: number
  scope: Scope
  revision: number
  ai: boolean
  queue: boolean
  database: string
  agent_enabled: boolean
  previous: { events: number; anomalies: number }
  series: Point[]
  hosts: Host[]
  incidents: Incident[]
  trials: Trial[]
}
export type Analysis = { mode: string; text: string }
export type Filters = { status?: string; severity?: string; kind?: string; q?: string; host?: string }
export type Context = {
  data: Data
  go: (page: Page, filters?: Filters) => void
  filters: Filters
  open: (incident: Incident) => void
  host: (name: string) => void
  refresh: () => void
  notice: (message: string) => void
  simulate: (scenario?: string) => void
}
export const colors = ['#ff6379', '#ff9957', '#f6ce60', '#61a6ff']
export const icons: Record<string, typeof Cpu> = {
  cpu: Cpu,
  database: Database,
  service: Unplug,
  outage: ServerOff,
  memory: MemoryStick,
  auth: KeyRound,
  login: UserRoundX,
  network: Network,
  disk: HardDrive,
  anomaly: Activity,
  normal: CheckCircle2,
  other: AlertTriangle,
}
export const scenarios: Record<string, [string, string]> = {
  database: ['Database outage', 'One database failure and ten downstream timeouts'],
  auth: ['Failed authentication', '47 failed sign-ins from one synthetic IP'],
  cpu: ['CPU overload', 'Raise CPU usage to 98% on web-prod-01'],
  memory: ['Memory pressure', 'Raise memory usage to 96% on worker-01'],
  network: ['Traffic anomaly', 'Replay a 1,920 Mbps sample on proxy-01'],
  outage: ['Host offline', 'Stop simulated heartbeats on win-srv-02'],
  service: ['Service interruption', 'Report a failed health check on cache-01'],
  normal: ['Normal activity', '12 routine samples to check for false positives'],
}
export const fmt = (n: number) => n.toLocaleString('en-US')
export const stamp = (ts: number) =>
  new Date(ts * 1000).toLocaleString('en-GB', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
export const time = (ts: number) =>
  new Date(ts * 1000).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
export const ago = (ts: number, now = Date.now() / 1000) => {
  const m = Math.floor((now - ts) / 60)
  return m < 1
    ? 'Just now'
    : m < 60
      ? m + ' min ago'
      : m < 1440
        ? Math.floor(m / 60) + ' hr ago'
        : Math.floor(m / 1440) + 'd ago'
}
export function aggregate(d: Data) {
  const active = d.incidents.filter((i) => i.status !== 'Resolved')
  const events = d.series.reduce((n, x) => n + x.system + x.security, 0)
  const anomalies = d.series.reduce((n, x) => n + x.anomalies, 0)
  const online = d.hosts.filter((h) => h.online).length
  return { active, events, anomalies, online }
}
export async function api<T>(url: string, method = 'GET', body?: unknown): Promise<T> {
  const r = await fetch('/api/' + url, {
    method,
    headers: { 'X-Sentinel': 'dashboard', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  })
  if (!r.ok) throw Error('Request failed (' + r.status + '). Please retry.')
  return r.json()
}
export function download(text: string, name: string) {
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }))
  link.download = name
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 2000)
}
