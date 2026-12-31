import { useCallback, useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import {
  Activity,
  ArrowRight,
  Bell,
  BellRing,
  Check,
  ChevronDown,
  ChevronsUpDown,
  Clock3,
  FlaskConical,
  Layers3,
  LayoutDashboard,
  LoaderCircle,
  Menu,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Sparkles,
  SquareTerminal,
  X,
} from 'lucide-react'
import '@fontsource-variable/inter'
import '@fontsource/ibm-plex-mono/latin-400.css'
import './style.css'
import './responsive.css'
import { Cards, Severity, Timeline } from './charts'
import { Detail, Empty, Incidents, Modal, Reports, SimulationDialog, Simulations } from './incidents'
import { Graph, HostView, Infrastructure, Logs } from './monitor'
import { BackgroundAlerts } from './notifications'
import {
  ago,
  aggregate,
  api,
  icons,
  pages,
  type Context,
  type Data,
  type Filters,
  type Page,
  type Scope,
  type Trial,
} from './data'

const pageIcons = [
  LayoutDashboard,
  ShieldAlert,
  Server,
  SquareTerminal,
  Network,
  FlaskConical,
  Sparkles,
  Settings,
]
type Overlay = 'chart' | 'search' | 'alerts' | 'simulation' | { caseId: number } | { name: string } | null

function Find({ ctx, close }: { ctx: Context; close: () => void }) {
  const [q, set] = useState('')
  const match = (s: string) => s.toLowerCase().includes(q.trim().toLowerCase())
  return (
    <Modal title="Search workspace" close={close}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          ctx.go('Log explorer', { q })
        }}
      >
        <label className="field">
          <Search size={17} />
          <input
            autoFocus
            value={q}
            onChange={(e) => set(e.target.value)}
            placeholder="Search incidents, hosts, logs…"
            maxLength={120}
          />
        </label>
      </form>
      <div className="results">
        {ctx.data.incidents
          .filter((i) => match(i.title + ' ' + i.host + ' #' + i.id))
          .slice(0, 5)
          .map((i) => (
            <button key={i.id} onClick={() => ctx.open(i)}>
              <ShieldAlert size={16} />
              {i.title}
              <small>#{i.id}</small>
            </button>
          ))}
        {ctx.data.hosts
          .filter((h) => match(h.name))
          .slice(0, 4)
          .map((h) => (
            <button key={h.name} onClick={() => ctx.host(h.name)}>
              <Server size={16} />
              {h.name}
              <small>Host</small>
            </button>
          ))}
        <button onClick={() => ctx.go('Log explorer', { q })}>
          <Search size={16} />
          Search all logs
          <ArrowRight size={15} />
        </button>
      </div>
    </Modal>
  )
}

function Preferences({
  ctx,
  alerts,
  toggle,
  name,
  rename,
}: {
  ctx: Context
  alerts: boolean
  toggle: () => void
  name: string
  rename: (n: string) => void
}) {
  const d = ctx.data
  return (
    <div className="stack">
      <section className="panel padded">
        <h2>Preferences</h2>
        <div className="pref">
          <span>Analyst name</span>
          <input
            className="field"
            value={name}
            maxLength={32}
            placeholder="Lab analyst"
            onChange={(e) => rename(e.target.value)}
          />
        </div>
        <label className="pref">
          Show new incident notifications in this browser
          <input type="checkbox" checked={alerts} onChange={toggle} />
        </label>
        <p>Preferences are saved on this device. This private lab uses a single analyst workspace.</p>
      </section>
      <BackgroundAlerts ctx={ctx} />
      <section className="panel padded">
        <h2>Runtime</h2>
        {[
          ['Storage', d.database === 'sqlite' ? 'SQLite' : 'PostgreSQL'],
          ['Ingestion', d.queue ? 'Redis Streams' : 'In process'],
          ['Detection', 'Rules + Isolation Forest'],
          ['Briefings', d.ai ? 'Ollama configured' : 'Local guidance'],
          ['Agent endpoint', d.agent_enabled ? 'Enabled' : 'Disabled'],
        ].map(([label, value]) => (
          <div className="pref" key={label}>
            {label}
            <b>{value}</b>
          </div>
        ))}
        <p>
          Set AGENT_TOKEN on the server and the agent, then start agent.py and switch to Connected agents. See
          README.md for the lab setup.
        </p>
        <a className="textBtn" href="/docs" target="_blank" rel="noreferrer">
          API documentation
          <ArrowRight size={14} />
        </a>
      </section>
    </div>
  )
}

function App() {
  const [initial] = useState(() => new URLSearchParams(location.search))
  const [scope, setScope] = useState<Scope>(initial.get('scope') === 'agents' ? 'agents' : 'lab')
  const selected = scope === 'agents' && initial.get('host')
  const [hours, setHours] = useState(24)
  const [page, setPage] = useState<Page>(
    selected ? 'Infrastructure' : initial.get('page') === 'notifications' ? 'Settings' : 'Overview',
  )
  const [filters, setFilters] = useState<Filters>({})
  const [data, setData] = useState<Data>()
  const [live, connected] = useState(false)
  const [failed, fail] = useState(false)
  const [menu, drop] = useState('')
  const [overlay, show] = useState<Overlay>(selected ? { name: selected } : null)
  const [scenario, choose] = useState('database')
  const [collapsed, collapse] = useState(false)
  const [mobile, drawer] = useState(false)
  const [toast, message] = useState('')
  const [alerts, toggle] = useState(localStorage.sfAlerts !== 'off')
  const [name, rename] = useState<string>(localStorage.sfName ?? 'Daniel Ayala')
  const [seen, read] = useState(Number(localStorage['sfSeen' + scope] || 0))
  const last = useRef<Record<string, number>>({})
  const lastAccess = useRef<number | undefined>(undefined)
  const serial = useRef(0)
  const notice = useCallback((s: string) => message(s), [])
  const refresh = useCallback(async () => {
    const n = ++serial.current
    try {
      const d = await api<Data>('overview?scope=' + scope + '&hours=' + hours)
      if (serial.current !== n) return
      const latest = d.incidents[0]
      if (
        latest &&
        last.current[scope] !== undefined &&
        latest.id > last.current[scope] &&
        localStorage.sfAlerts !== 'off'
      ) {
        message(latest.severity + ' · ' + latest.title + ' on ' + latest.host)
      }
      last.current[scope] = latest?.id || 0
      const recent = d.hosts.find((h) => h.name === 'local-host')?.investigation?.recent
      if (recent) {
        const access = recent[0]
        if (
          access &&
          lastAccess.current !== undefined &&
          access.id > lastAccess.current &&
          localStorage.sfAlerts !== 'off'
        ) {
          message('Decoy access · ' + access.message.split(' · ')[0])
        }
        lastAccess.current = access?.id ?? 0
      }
      setData(d)
      fail(false)
    } catch {
      if (n === serial.current) fail(true)
    }
  }, [scope, hours])

  useEffect(() => {
    refresh()
    const live = new EventSource('/api/live')
    live.onopen = () => connected(true)
    live.onmessage = () => refresh()
    live.onerror = () => connected(false)
    const retry = setInterval(() => {
      if (live.readyState !== 1) refresh()
    }, 12000)
    return () => {
      live.close()
      clearInterval(retry)
      serial.current++
    }
  }, [refresh])
  useEffect(() => {
    if (!toast) return
    const t = setTimeout(() => message(''), 4200)
    return () => clearTimeout(t)
  }, [toast])
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        show('search')
      }
      if (e.key === 'Escape') {
        drop('')
        drawer(false)
      }
    }
    const hide = (e: MouseEvent) => {
      if (!(e.target as HTMLElement).closest('.dropdown')) drop('')
    }
    window.addEventListener('keydown', key)
    window.addEventListener('click', hide)
    return () => {
      window.removeEventListener('keydown', key)
      window.removeEventListener('click', hide)
    }
  }, [])
  function close() {
    if (new URLSearchParams(location.search).has('host')) {
      history.replaceState(null, '', '?scope=' + scope)
    }
    show(null)
  }
  function go(p: Page, f: Filters = {}) {
    close()
    drop('')
    drawer(false)
    setPage(p)
    setFilters(f)
    window.scrollTo({ top: 0 })
  }
  function switchTo(s: Scope) {
    if (s !== scope) {
      setData(undefined)
      setScope(s)
      read(Number(localStorage['sfSeen' + s] || 0))
      go('Overview')
      history.replaceState(null, '', '?scope=' + s)
    }
    drop('')
  }
  if (!data)
    return (
      <div className="loading">
        <img src="/mark.svg" alt="" />
        SentinelFlow
        {failed ? (
          <button className="secondary" onClick={refresh}>
            Connection failed · Retry
          </button>
        ) : (
          <LoaderCircle className="spin" size={20} />
        )}
      </div>
    )

  const ctx: Context = {
    data,
    filters,
    go,
    refresh,
    notice,
    open: (i) => show({ caseId: i.id }),
    host: (name) => show({ name }),
    simulate: (s = 'database') => {
      choose(s)
      show('simulation')
    },
  }
  function complete(t: Trial) {
    const description = t.false_positives
      ? t.false_positives + ' false positives'
      : t.detected
        ? 'Incident detected'
        : t.expected
          ? 'No incident detected'
          : 'No false positives'
    last.current[scope] = t.incidents[0] || last.current[scope]
    notice(description + ' · ' + t.events + ' signals · ' + t.duration_ms + ' ms')
    refresh()
    if (t.incidents.length) show({ caseId: t.incidents[0] })
    else go('Simulations')
  }
  const { active } = aggregate(data)
  const incident =
    overlay && typeof overlay === 'object' && 'caseId' in overlay
      ? data.incidents.find((i) => i.id === overlay.caseId)
      : undefined
  const host =
    overlay && typeof overlay === 'object' && 'name' in overlay
      ? data.hosts.find((h) => h.name === overlay.name)
      : undefined
  const nav = (index: number) => {
    const label = pages[index],
      Icon = pageIcons[index]
    return (
      <button
        key={index}
        className={'navLink ' + (page === label ? 'current' : '')}
        title={label}
        onClick={() => go(label)}
      >
        <Icon size={18} />
        <span>{label}</span>
        {index === 1 && active.length > 0 && <b>{active.length}</b>}
      </button>
    )
  }
  const online = live && !failed
  const shortName = name.trim() || 'Lab analyst'
  const toggler = (s: string) => drop(menu === s ? '' : s)
  const options: Scope[] = ['lab', 'agents']
  const contentKey = JSON.stringify(filters) + scope
  return (
    <div className={'shell ' + (collapsed ? 'compact ' : '') + (mobile ? 'mobileOpen' : '')}>
      {mobile && <button className="shade" aria-label="Close sidebar" onClick={() => drawer(false)} />}
      <aside>
        <button className="brand" onClick={() => go('Overview')}>
          <img src="/mark.svg" alt="SentinelFlow" />
          <span>
            Sentinel<em>Flow</em>
          </span>
        </button>
        <nav>
          <h4>Workspace</h4>
          {[0, 1, 2, 3, 4].map(nav)}
          <h4>Intelligence</h4>
          {[6, ...(scope === 'lab' ? [5] : [])].map(nav)}
        </nav>
        <div className="sidebarBottom">
          <div className="engine">
            <Activity size={18} />
            <span>Detection engine</span>
            <i className={online ? 'lit' : ''} />
          </div>
          {nav(7)}
          <button className="profile" title="Analyst preferences" onClick={() => go('Settings')}>
            <b>
              {shortName
                .split(/\s+/)
                .map((n) => n[0])
                .slice(0, 2)
                .join('')
                .toUpperCase()}
            </b>
            <span>
              {shortName}
              <small>SOC Analyst</small>
            </span>
            <ChevronsUpDown size={15} />
          </button>
        </div>
      </aside>
      <div className="main">
        <header>
          <button title="Toggle sidebar" className="icon collapse" onClick={() => collapse(!collapsed)}>
            {collapsed ? <PanelLeftOpen size={18} /> : <PanelLeftClose size={18} />}
          </button>
          <button title="Open navigation" className="icon mobileMenu" onClick={() => drawer(true)}>
            <Menu size={20} />
          </button>
          <span className="divider" />
          <button className="search" onClick={() => show('search')}>
            <Search size={17} />
            <span>Search incidents, hosts, logs...</span>
            <kbd>Ctrl K</kbd>
          </button>
          <div className="dropdown">
            <button className="env" onClick={() => toggler('scope')}>
              <Layers3 size={16} />
              {scope === 'lab' ? 'Lab environment' : 'Connected agents'}
              <ChevronDown size={14} />
            </button>
            {menu === 'scope' && (
              <div className="popover">
                {options.map((s) => (
                  <button onClick={() => switchTo(s)} key={s}>
                    {s === 'lab' ? 'Lab environment' : 'Connected agents'}
                    {s === scope && <Check size={15} />}
                  </button>
                ))}
              </div>
            )}
          </div>
          <span className="divider" />
          <button
            className="icon bell"
            title="Notifications"
            onClick={() => {
              show('alerts')
              const id = data.incidents[0]?.id || 0
              localStorage['sfSeen' + scope] = String(id)
              read(id)
            }}
          >
            <Bell size={19} />
            {active.some((i) => i.id > seen) && <i />}
          </button>
        </header>
        <main>
          <div className="heading">
            <div className="row">
              <h1>{page === 'Overview' ? 'Security overview' : page}</h1>
              {page === 'Overview' && (
                <span className={'live ' + (online ? '' : 'offline')}>
                  <i />
                  {online ? 'Live' : 'Reconnecting'}
                </span>
              )}
            </div>
            <div className="actions">
              {['Overview', 'Log explorer', 'AI reports'].includes(page) && (
                <div className="dropdown">
                  <button className="secondary" onClick={() => toggler('hours')}>
                    <Clock3 size={16} />
                    Last {hours === 1 ? 'hour' : hours + ' hours'}
                    <ChevronDown size={14} />
                  </button>
                  {menu === 'hours' && (
                    <div className="popover">
                      {[1, 6, 24].map((h) => (
                        <button
                          key={h}
                          onClick={() => {
                            setHours(h)
                            drop('')
                          }}
                        >
                          Last {h === 1 ? 'hour' : h + ' hours'}
                          {h === hours && <Check size={14} />}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
              {scope === 'lab' && page !== 'Settings' && (
                <button className="primary" onClick={() => ctx.simulate()}>
                  <Play size={15} />
                  Run simulation
                </button>
              )}
            </div>
          </div>
          {failed && (
            <button className="warning" onClick={refresh}>
              Data unavailable. Showing last snapshot. Click to retry.
            </button>
          )}
          {page === 'Overview' && (
            <div className="stack">
              <Cards {...ctx} />
              <div className="chartRow">
                <Timeline data={data} expand={() => show('chart')} />
                <Severity {...ctx} />
              </div>
              <Incidents ctx={ctx} compact />
            </div>
          )}
          {page === 'Incidents' && <Incidents key={contentKey} ctx={ctx} />}
          {page === 'Infrastructure' && <Infrastructure {...ctx} />}
          {page === 'Log explorer' && <Logs key={contentKey + hours} {...ctx} />}
          {page === 'Dependency map' && <Graph key={contentKey} {...ctx} />}
          {page === 'Simulations' && <Simulations {...ctx} />}
          {page === 'AI reports' && <Reports {...ctx} />}
          {page === 'Settings' && (
            <Preferences
              ctx={ctx}
              alerts={alerts}
              toggle={() => {
                localStorage.sfAlerts = alerts ? 'off' : 'on'
                toggle(!alerts)
              }}
              name={name}
              rename={(s) => {
                localStorage.sfName = s
                rename(s)
              }}
            />
          )}
        </main>
      </div>
      {overlay === 'search' && <Find ctx={ctx} close={close} />}
      {overlay === 'chart' && (
        <Modal wide title={'Last ' + hours + ' hours'} close={close}>
          <Timeline data={data} />
        </Modal>
      )}
      {overlay === 'simulation' && (
        <SimulationDialog ctx={ctx} initial={scenario} close={close} complete={complete} />
      )}
      {incident && <Detail key={incident.id} ctx={ctx} incident={incident} close={close} />}
      {host && <HostView key={host.name} ctx={ctx} host={host} close={close} />}
      {overlay === 'alerts' && (
        <Modal drawer title="Notifications" close={close}>
          <p>{active.length} active incidents · Newest first</p>
          <div className="results">
            {active.map((i) => {
              const Icon = icons[i.kind]
              return (
                <button key={i.id} onClick={() => ctx.open(i)}>
                  <Icon size={17} />
                  <span>
                    {i.title}
                    <small>
                      {i.host} · {i.severity}
                    </small>
                  </span>
                  <small>{ago(i.ts)}</small>
                </button>
              )
            })}
            {!active.length && <Empty>No active incidents.</Empty>}
          </div>
        </Modal>
      )}
      {toast && (
        <button className="toast" role="status" onClick={() => message('')}>
          <BellRing size={17} />
          {toast}
          <X size={14} />
        </button>
      )}
    </div>
  )
}

createRoot(document.getElementById('root')!).render(<App />)
