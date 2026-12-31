import { useEffect, useRef, useState, type ReactNode } from 'react'
import { MemoryPanel } from './memory'
import { EvidencePanel } from './investigation'
import {
  ArrowRight,
  ChevronRight,
  CircleCheck,
  Download,
  Filter,
  History,
  LoaderCircle,
  Network,
  Play,
  Search,
  Server,
  Sparkles,
  X,
} from 'lucide-react'
import {
  ago,
  aggregate,
  api,
  colors,
  download,
  fmt,
  icons,
  levels,
  scenarios,
  stamp,
  type Analysis,
  type Context,
  type Incident,
  type Status,
  type Trial,
} from './data'

export function Modal({
  title,
  close,
  children,
  drawer = false,
  wide = false,
}: {
  title: string
  close: () => void
  children: ReactNode
  drawer?: boolean
  wide?: boolean
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const el = ref.current!
    el.showModal()
    return () => el.close()
  }, [])
  return (
    <dialog
      className={(drawer ? 'drawer ' : '') + (wide ? 'wide' : '')}
      aria-label={title}
      ref={ref}
      onCancel={(e) => {
        e.preventDefault()
        close()
      }}
      onClick={(e) => {
        if (e.target === ref.current) close()
      }}
    >
      <div className="dialogBody">
        <div className="modalHead">
          <h2>{title}</h2>
          <button className="icon" aria-label="Close" onClick={close}>
            <X size={19} />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  )
}

export function Badge({ incident: i }: { incident: Incident }) {
  const color = colors[levels.indexOf(i.severity)]
  return (
    <span className="badge" style={{ color, background: color + '17', borderColor: color + '28' }}>
      <i />
      {i.severity}
    </span>
  )
}
export function State({ status }: { status: string }) {
  return (
    <span className={'status ' + status}>
      <i />
      {status}
    </span>
  )
}
export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>
}

export function Incidents({ ctx, compact = false }: { ctx: Context; compact?: boolean }) {
  const { data, go, filters, open } = ctx
  const [status, setStatus] = useState(filters.status || 'All statuses')
  const [severity, setSeverity] = useState(filters.severity || 'All severities')
  const [q, search] = useState(filters.q || '')
  const [limit, show] = useState(20)
  const [sort, setSort] = useState('Newest first')
  const rows = compact
    ? data.incidents.slice(0, 6)
    : data.incidents.filter(
        (i) =>
          (status === 'All statuses' ||
            i.status === status ||
            (status === 'Active' && i.status !== 'Resolved')) &&
          (severity === 'All severities' || severity === i.severity) &&
          [i.title, i.host, '#' + i.id, ...i.affected]
            .join(' ')
            .toLowerCase()
            .includes(q.trim().toLowerCase()),
      )
  if (!compact && sort === 'Priority first')
    rows.sort((a, b) => levels.indexOf(a.severity) - levels.indexOf(b.severity))
  return (
    <section className="panel tablePanel">
      {compact ? (
        <div className="panelHead">
          <h2>Recent incidents</h2>
          <button className="textBtn" onClick={() => go('Incidents')}>
            View all <ArrowRight size={15} />
          </button>
        </div>
      ) : (
        <div className="tools">
          <label className="field">
            <Search size={16} />
            <input
              value={q}
              onChange={(e) => search(e.target.value)}
              placeholder="Search incidents or hosts"
            />
          </label>
          <Filter size={16} />
          <select aria-label="Filter severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            {['All severities', ...levels].map((l) => (
              <option key={l}>{l}</option>
            ))}
          </select>
          <select aria-label="Filter status" value={status} onChange={(e) => setStatus(e.target.value)}>
            {['All statuses', 'Active', 'Open', 'Investigating', 'Resolved'].map((l) => (
              <option key={l}>{l}</option>
            ))}
          </select>
          <select aria-label="Sort" value={sort} onChange={(e) => setSort(e.target.value)}>
            <option>Newest first</option>
            <option>Priority first</option>
          </select>
        </div>
      )}
      <div className="scroll">
        <table className="incidents">
          <thead>
            <tr>
              <th>Incident</th>
              <th>Severity</th>
              <th>Affected host</th>
              <th>Status</th>
              <th>Detected</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, limit).map((i) => {
              const Icon = icons[i.kind] || icons.other,
                color = colors[levels.indexOf(i.severity)]
              return (
                <tr key={i.id} className="interactive" onClick={() => open(i)}>
                  <td>
                    <button className="incidentName">
                      <span className="caseIcon" style={{ color, background: color + '13' }}>
                        <Icon size={17} />
                      </span>
                      <span>
                        {i.title}
                        <small>{i.host}</small>
                      </span>
                    </button>
                  </td>
                  <td>
                    <Badge incident={i} />
                  </td>
                  <td>
                    <span className="row hostName">
                      <Server size={14} />
                      {i.host}
                      {i.affected.length > 0 && <small>+{i.affected.length}</small>}
                    </span>
                  </td>
                  <td>
                    <State status={i.status} />
                  </td>
                  <td className="muted" title={stamp(i.ts)}>
                    {ago(i.ts, data.now)}
                  </td>
                  <td>
                    <ChevronRight size={16} />
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {!rows.length && <Empty>No matching incidents.</Empty>}
      {!compact && (
        <div className="footer">
          {rows.length} incidents · Last 7 days and all active incidents
          {limit < rows.length && (
            <button className="textBtn" onClick={() => show(limit + 20)}>
              Show more
            </button>
          )}
        </div>
      )}
    </section>
  )
}

function Guidance({
  ctx,
  incident,
  onReport,
}: {
  ctx: Context
  incident?: Incident
  onReport?: (r: Analysis) => void
}) {
  const [result, set] = useState<Analysis>()
  const [busy, wait] = useState(false)
  const { data, notice } = ctx
  async function generate() {
    wait(true)
    try {
      const report = await api<Analysis>(
        'analysis?scope=' + data.scope + (incident ? '&incident_id=' + incident.id : ''),
        'POST',
      )
      set(report)
      onReport?.(report)
    } catch {
      notice('Analysis could not be loaded.')
    } finally {
      wait(false)
    }
  }
  return (
    <div className="guidance">
      <div className="row">
        <Sparkles size={17} />
        <h3>{incident ? 'Investigation guidance' : 'Analyst briefing'}</h3>
      </div>
      {incident && !incident.memory && <p>{incident.action}</p>}
      {result && (
        <>
          <h4>{result.mode}</h4>
          <p className="pre">{result.text}</p>
        </>
      )}
      {(!incident || data.ai) && (
        <button className="secondary" onClick={generate} disabled={busy}>
          {busy && <LoaderCircle className="spin" size={15} />}
          {busy
            ? 'Analyzing…'
            : result
              ? 'Regenerate'
              : data.ai
                ? 'Generate AI analysis'
                : 'Generate local briefing'}
        </button>
      )}
      {!data.ai && !incident && (
        <p>Local guidance uses detection rules. Configure Ollama for AI-generated summaries.</p>
      )}
      {data.ai && (
        <p>
          Only category, severity, state and impact counts go to the configured model. Verify recommendations
          before acting.
        </p>
      )}
    </div>
  )
}

export function Detail({ ctx, incident: i, close }: { ctx: Context; incident: Incident; close: () => void }) {
  const [note, set] = useState('')
  const [status, choose] = useState<Status>(i.status)
  const [saving, wait] = useState(false)
  const trial = ctx.data.trials.find((t) => t.incidents.includes(i.id))
  const memory =
    i.memory ??
    (i.kind === 'memory' && i.status !== 'Resolved'
      ? ctx.data.hosts.find((h) => h.name === i.host)?.memory
      : undefined)
  async function save() {
    wait(true)
    try {
      await api('incidents/' + i.id, 'PATCH', { note, status })
      ctx.refresh()
      ctx.notice('Incident #' + i.id + ' updated')
      set('')
    } catch {
      ctx.notice('Could not save changes.')
    } finally {
      wait(false)
    }
  }
  return (
    <Modal drawer title={'Incident #' + i.id} close={close}>
      <div className="row">
        <Badge incident={i} />
        <State status={i.status} />
      </div>
      <h1>{i.title}</h1>
      <p>{i.evidence}</p>
      {trial && (
        <p className="trialInfo">
          Simulation · {trial.events} signals · {trial.duration_ms} ms processing time
        </p>
      )}
      <div className="meta">
        <span>{i.affected.length ? 'Likely root cause' : 'Affected host'}</span>
        <button className="textBtn" onClick={() => ctx.host(i.host)}>
          {i.host}
          <ChevronRight size={14} />
        </button>
        <span>Detected</span>
        {stamp(i.ts)}
      </div>
      {i.affected.length > 0 && (
        <div className="impact">
          <h3>{i.affected.length} dependent services affected</h3>
          <p>{i.affected.join(' · ')}</p>
          <button className="textBtn" onClick={() => ctx.go('Dependency map', { host: i.host })}>
            <Network size={15} />
            Inspect dependencies
            <ArrowRight size={15} />
          </button>
        </div>
      )}
      {memory && <MemoryPanel reading={memory} ctx={ctx} saved={!!i.memory} />}
      {i.host === 'local-host' && ctx.data.scope === 'agents' && (
        <EvidencePanel incident={i} revision={ctx.data.revision} />
      )}
      {(!memory || ctx.data.ai) && <Guidance ctx={ctx} incident={i} />}
      <h3>Update incident</h3>
      <textarea
        value={note}
        onChange={(e) => set(e.target.value)}
        maxLength={800}
        placeholder="Add an investigation note…"
        aria-label="Investigation note"
      />
      <div className="spread">
        <select
          aria-label="Incident status"
          value={status}
          onChange={(e) => choose(e.target.value as Status)}
        >
          <option>Open</option>
          <option>Investigating</option>
          <option>Resolved</option>
        </select>
        <button disabled={saving || (!note.trim() && status === i.status)} onClick={save} className="primary">
          Save update
        </button>
      </div>
      <h3 className="row">
        <History size={16} />
        Activity history
      </h3>
      {[...i.history].reverse().map((h, j) => (
        <div className="history" key={j}>
          <div className="spread">
            <State status={h.status} />
            <small>{stamp(h.ts)}</small>
          </div>
          {h.note && <p dir="auto">{h.note}</p>}
        </div>
      ))}
    </Modal>
  )
}

export function Reports(ctx: Context) {
  const [report, setReport] = useState<Analysis>()
  const d = ctx.data,
    { events, anomalies, active, online } = aggregate(d)
  const summary = [
    'SentinelFlow · ' + (d.scope === 'lab' ? 'Simulation lab' : 'Connected agents'),
    stamp(d.now) + ' · Last ' + d.hours + 'h',
    online + ' of ' + d.hosts.length + ' hosts online',
    fmt(events) + ' events processed',
    anomalies + ' anomalies',
    active.length + ' unresolved incidents',
  ]
  const body =
    summary.join('\n') +
    '\n\n' +
    active
      .map((i) =>
        [
          '#' + i.id + ' · ' + i.title + ' · ' + i.severity + ' · ' + i.status,
          i.host + ' · ' + stamp(i.ts),
          i.evidence,
          ...(i.memory ? ['Last profiled alert · ' + stamp(i.memory.ts), i.memory.summary] : []),
          i.action,
        ].join('\n'),
      )
      .join('\n\n')
  return (
    <div className="stack">
      <section className="panel padded">
        <div className="spread">
          <h2>Operations report</h2>
          <button
            className="secondary"
            onClick={() =>
              download(
                body + (report ? '\n\n' + report.mode + '\n' + report.text : ''),
                'SentinelFlow-report.txt',
              )
            }
          >
            <Download size={16} />
            Export report
          </button>
        </div>
        <p>{summary.slice(1).join(' · ')}</p>
        <Guidance ctx={ctx} onReport={setReport} />
      </section>
      <Incidents ctx={ctx} compact />
    </div>
  )
}

export function SimulationDialog({
  ctx,
  initial,
  close,
  complete,
}: {
  ctx: Context
  initial: string
  close: () => void
  complete: (t: Trial) => void
}) {
  const [scenario, pick] = useState(initial)
  const [busy, wait] = useState(false)
  async function run() {
    wait(true)
    try {
      complete(await api<Trial>('simulations/' + scenario, 'POST'))
    } catch {
      ctx.notice('Simulation failed. Check the API connection.')
      wait(false)
    }
  }
  return (
    <Modal title="Run simulation" close={close}>
      <p>Replay synthetic events in the lab. Connected hosts stay untouched.</p>
      <div className="options">
        {Object.entries(scenarios).map(([key, info]) => {
          const Icon = icons[key]
          return (
            <button key={key} aria-pressed={key === scenario} onClick={() => pick(key)}>
              <Icon size={19} />
              <div>
                {info[0]}
                <small>{info[1]}</small>
              </div>
              {key === scenario && <CircleCheck size={17} />}
            </button>
          )
        })}
      </div>
      <div className="end">
        <button className="secondary" onClick={close}>
          Cancel
        </button>
        <button className="primary" disabled={busy} onClick={run}>
          <Play size={15} />
          {busy ? 'Running…' : 'Run simulation'}
        </button>
      </div>
    </Modal>
  )
}

export function Simulations(ctx: Context) {
  const trials = ctx.data.trials
  const positives = trials.filter((t) => t.expected)
  const detected = positives.filter((t) => t.detected)
  return (
    <div className="stack">
      <section className="panel padded">
        <h2>Detection performance</h2>
        <p>
          Last {trials.length} lab runs · {detected.length} of {positives.length} expected incidents detected
          · {trials.reduce((a, t) => a + t.false_positives, 0)} false positives
        </p>
        <div className="scenarioGrid">
          {Object.entries(scenarios).map(([key, info]) => {
            const Icon = icons[key]
            return (
              <button className="secondary" key={key} onClick={() => ctx.simulate(key)}>
                <Icon size={16} />
                {info[0]}
                <Play size={14} />
              </button>
            )
          })}
        </div>
      </section>
      <section className="panel tablePanel">
        <div className="panelHead">
          <h2>Simulation history</h2>
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {['Time', 'Scenario', 'Signals', 'Detected', 'False positives', 'Processing', 'Incident'].map(
                  (t) => (
                    <th key={t}>{t}</th>
                  ),
                )}
              </tr>
            </thead>
            <tbody>
              {trials.map((t) => {
                const incident = ctx.data.incidents.find((i) => i.id === t.incidents[0])
                return (
                  <tr key={t.id}>
                    <td>{stamp(t.ts)}</td>
                    <td>{scenarios[t.scenario][0]}</td>
                    <td>{t.events}</td>
                    <td>
                      {t.detected} / {t.expected}
                    </td>
                    <td>{t.false_positives}</td>
                    <td>{t.duration_ms} ms</td>
                    <td>
                      {incident ? (
                        <button className="textBtn" onClick={() => ctx.open(incident)}>
                          #{incident.id}
                        </button>
                      ) : (
                        '—'
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        {!trials.length && <Empty>Run a scenario to measure the detection engine.</Empty>}
      </section>
    </div>
  )
}
