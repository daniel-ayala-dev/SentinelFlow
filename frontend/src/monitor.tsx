import { useEffect, useState } from 'react'
import { ArrowRight, ChevronRight, Download, Pause, Play, Search, Server } from 'lucide-react'
import { ago, api, download, fmt, stamp, type Context, type Host, type Log, type Metric } from './data'
import { Empty, Modal, State } from './incidents'
import { Spark } from './charts'
import { MemoryPanel } from './memory'
import { WindowsPanel, eventLabels } from './windows'
import { BehaviorPanel, behaviorLabels } from './behavior'
import { InvestigationPanel } from './investigation'

const measures = ['cpu', 'memory', 'disk', 'network'] as const
const labels = ['CPU', 'Memory', 'Disk', 'Network']
function meterColor(n: number) {
  return n >= 90 ? 'var(--red)' : n >= 75 ? 'var(--gold)' : 'var(--mint)'
}
function Meter({ n }: { n: number }) {
  return (
    <div className="meter">
      <div>
        <span style={{ width: n + '%', background: meterColor(n) }} />
      </div>
      {n.toFixed(0)}%
    </div>
  )
}

export function Infrastructure(ctx: Context) {
  const [query, search] = useState('')
  const [status, pick] = useState('All hosts')
  const hosts = ctx.data.hosts.filter(
    (h) =>
      h.name.toLowerCase().includes(query.toLowerCase()) &&
      (status === 'All hosts' || (status === 'Online') === h.online),
  )
  return (
    <section className="panel tablePanel">
      <div className="tools">
        <label className="field">
          <Search size={16} />
          <input placeholder="Search hosts" value={query} onChange={(e) => search(e.target.value)} />
        </label>
        <select aria-label="Availability" value={status} onChange={(e) => pick(e.target.value)}>
          <option>All hosts</option>
          <option>Online</option>
          <option>Offline</option>
        </select>
      </div>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              {['Host', 'OS', 'Status', ...labels, 'Last seen', ''].map((v) => (
                <th key={v}>{v}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {hosts.map((h) => (
              <tr key={h.name} className="interactive" onClick={() => ctx.host(h.name)}>
                <td>
                  <button className="row">
                    <Server size={15} />
                    {h.name}
                  </button>
                </td>
                <td>{h.platform}</td>
                <td>
                  <State status={h.online ? 'Online' : 'Offline'} />
                </td>
                {measures.map((k) => (
                  <td key={k}>
                    {!h.online || !h.sample ? (
                      '—'
                    ) : k === 'network' ? (
                      h.sample.network + ' Mbps'
                    ) : (
                      <Meter n={h.sample[k]} />
                    )}
                  </td>
                ))}
                <td>{ago(h.seen, ctx.data.now)}</td>
                <td>
                  <ChevronRight size={15} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!hosts.length && (
        <Empty>
          {ctx.data.hosts.length
            ? 'No matching hosts.'
            : 'No agents connected. See Settings for the local agent setup.'}
        </Empty>
      )}
    </section>
  )
}

export function HostView({ host, ctx, close }: { host: Host; ctx: Context; close: () => void }) {
  const [history, set] = useState<(Metric & { ts: number })[]>([])
  const [error, fail] = useState(false)
  useEffect(() => {
    let stale = false
    api<(Metric & { ts: number })[]>('hosts/' + encodeURIComponent(host.name) + '?scope=' + ctx.data.scope)
      .then((r) => {
        if (!stale) {
          set(r)
          fail(false)
        }
      })
      .catch(() => !stale && fail(true))
    return () => {
      stale = true
    }
  }, [host.name, ctx.data.revision])
  return (
    <Modal drawer title={host.name} close={close}>
      <div className="spread">
        <State status={host.online ? 'Online' : 'Offline'} />
        {host.platform}
      </div>
      <p>
        Last seen {stamp(host.seen)} · {history.length} recent samples
      </p>
      {error && <p className="red">History unavailable.</p>}
      {host.investigation && <InvestigationPanel ctx={ctx} host={host} />}
      {host.behavior && <BehaviorPanel ctx={ctx} host={host} />}
      {host.windows && <WindowsPanel ctx={ctx} host={host} />}
      {host.memory && (
        <MemoryPanel
          reading={host.memory}
          ctx={ctx}
          related={ctx.data.incidents.find(
            (i) => i.host === host.name && i.kind === 'memory' && i.status !== 'Resolved',
          )}
        />
      )}
      {host.baseline && ctx.data.scope === 'agents' && (
        <p className="modelStatus">
          <strong>Isolation Forest</strong>
          {host.baseline.trained_on > 0
            ? ' · ' + host.baseline.trained_on + ' training samples · ' + host.baseline.features.join(', ')
            : ' · Learning · ' + host.baseline.samples + ' / ' + host.baseline.minimum + ' samples'}
          <small>Threshold alerts stay active. Readings at or above 90% are excluded from training.</small>
        </p>
      )}
      {measures.map((k, i) => (
        <div key={k} className="hostMetric">
          <div>
            {labels[i]}
            <strong className={host.sample && k !== 'network' && host.sample[k] >= 90 ? 'red' : ''}>
              {host.sample ? host.sample[k] + (k === 'network' ? ' Mbps' : '%') : '—'}
            </strong>
          </div>
          {history.length > 1 && (
            <Spark
              values={history.map((s) => s[k])}
              color={['#30dbb5', '#ad87ff', '#f7cb55', '#6baaff'][i]}
            />
          )}
        </div>
      ))}
      <div className="end">
        <button className="textBtn" onClick={() => ctx.go('Log explorer', { host: host.name })}>
          Host logs
          <ArrowRight size={15} />
        </button>
        <button className="textBtn" onClick={() => ctx.go('Incidents', { q: host.name })}>
          Related incidents
          <ArrowRight size={15} />
        </button>
      </div>
      <h3>Depends on</h3>
      <p>{host.dependencies.join(', ') || 'No dependencies configured.'}</p>
      <button className="secondary" onClick={() => ctx.go('Dependency map', { host: host.name })}>
        Explore dependency map
      </button>
    </Modal>
  )
}

export function Logs(ctx: Context) {
  const [q, search] = useState(ctx.filters.q || '')
  const [kind, pick] = useState(ctx.filters.kind || '')
  const [host, select] = useState(ctx.filters.host || '')
  const [paused, pause] = useState(false)
  const [logs, set] = useState<Log[]>([])
  const [error, fail] = useState(false)
  const [trail, back] = useState<number[]>([])
  const before = trail.at(-1) || 0
  const revision = paused || before ? 0 : ctx.data.revision
  const { hours, scope } = ctx.data
  useEffect(() => {
    let stale = false
    const timer = setTimeout(() => {
      api<Log[]>(
        'logs?' + new URLSearchParams({ scope, q, kind, host, hours: String(hours), before: String(before) }),
      )
        .then((r) => {
          if (!stale) {
            set(r)
            fail(false)
          }
        })
        .catch(() => !stale && fail(true))
    }, 130)
    return () => {
      stale = true
      clearTimeout(timer)
    }
  }, [revision, q, kind, host, hours, scope, before])
  return (
    <section className="panel tablePanel">
      <div className="tools">
        <label className="field">
          <Search size={16} />
          <input
            placeholder="Search logs, host or IP"
            maxLength={120}
            value={q}
            onChange={(e) => {
              search(e.target.value)
              back([])
            }}
          />
        </label>
        <select
          aria-label="Log type"
          value={kind}
          onChange={(e) => {
            pick(e.target.value)
            back([])
          }}
        >
          {Object.entries({
            '': 'All events',
            anomalies: 'Anomalies',
            security: 'Security',
            auth_failure: 'Sign-in failures',
            ...(ctx.data.scope === 'agents'
              ? {
                  windows: 'All Windows events',
                  ...eventLabels,
                  behavior: 'Program activity',
                  behavior_alert: 'Behavior alerts',
                  ...behaviorLabels,
                }
              : {}),
            metrics: 'Metrics',
            down: 'Offline',
            db_error: 'Database errors',
            service_error: 'Service failures',
            info: 'Information',
          }).map(([v, t]) => (
            <option key={v} value={v}>
              {t}
            </option>
          ))}
        </select>
        <select
          aria-label="Host"
          value={host}
          onChange={(e) => {
            select(e.target.value)
            back([])
          }}
        >
          <option value="">All hosts</option>
          {ctx.data.hosts.map((h) => (
            <option key={h.name}>{h.name}</option>
          ))}
        </select>
        <button className="secondary" disabled={!!before} onClick={() => pause(!paused)}>
          {paused ? <Play size={14} /> : <Pause size={14} />}
          {paused ? 'Resume' : 'Pause'}
        </button>
        <button
          title="Export current page as JSON"
          className="icon"
          onClick={() => download(JSON.stringify(logs, null, 2), 'events.json')}
        >
          <Download size={17} />
        </button>
      </div>
      <div className="scroll">
        <table className="logs">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Host</th>
              <th>Event type</th>
              <th>Message</th>
              <th>Count</th>
            </tr>
          </thead>
          <tbody>
            {logs.map((e) => (
              <tr key={e.id}>
                <td>{stamp(e.ts)}</td>
                <td>
                  <button className="textBtn" onClick={() => ctx.host(e.host)}>
                    {e.host}
                  </button>
                </td>
                <td className={e.anomaly ? 'purple' : e.kind === 'auth_failure' ? 'red' : 'muted'}>
                  {eventLabels[e.kind] || behaviorLabels[e.kind] || e.kind}
                </td>
                <td>
                  {e.message}
                  {e.source ? ' · ' + e.source : ''}
                </td>
                <td>{fmt(e.count)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {error ? (
        <Empty>Unable to load events.</Empty>
      ) : (
        !logs.length && <Empty>No matching events in this time range.</Empty>
      )}
      <div className="footer">
        Page {trail.length + 1} · {logs.length} log entries
        <div className="row">
          <button disabled={!before} onClick={() => back(trail.slice(0, -1))}>
            Newer
          </button>
          <button disabled={logs.length < 100} onClick={() => back([...trail, logs.at(-1)!.id])}>
            Older
          </button>
        </div>
      </div>
    </section>
  )
}

export function Graph(ctx: Context) {
  const hosts = ctx.data.hosts
  const [root, pick] = useState(
    ctx.filters.host ||
      ctx.data.incidents
        .filter((i) => i.status !== 'Resolved' && i.affected.length > 0)
        .sort((a, b) => b.affected.length - a.affected.length)[0]?.host ||
      hosts.find((h) => hosts.some((n) => n.dependencies.includes(h.name)))?.name ||
      hosts[0]?.name,
  )
  if (!hosts.length)
    return (
      <section className="panel">
        <Empty>No connected services to map.</Empty>
      </section>
    )
  const selected = root || hosts[0].name
  const layers = [[selected]],
    seen = new Set([selected])
  for (let i = 0; i < layers.length; i++) {
    const parents = layers[i]
    const order = (h: Host) => {
      const deps = h.dependencies.filter((d) => parents.includes(d))
      return deps.reduce((n, d) => n + parents.indexOf(d), 0) / deps.length
    }
    const next = hosts
      .filter((h) => !seen.has(h.name) && h.dependencies.some((d) => parents.includes(d)))
      .sort((a, b) => order(a) - order(b))
      .map((h) => h.name)
    if (next.length) {
      layers.push(next)
      next.forEach((n) => seen.add(n))
    }
  }
  const height = Math.max(310, Math.max(...layers.map((l) => l.length)) * 73)
  const width = Math.max(layers.length, 2) * 250
  const layout = layers.flatMap((names, l) =>
    names.map((name, i) => ({ name, x: 125 + l * 250, y: ((i + 0.5) * height) / names.length })),
  )
  const incident = ctx.data.incidents.find(
    (i) => i.host === selected && i.affected.length && i.status !== 'Resolved',
  )
  const parents = hosts.find((h) => h.name === selected)?.dependencies || []
  return (
    <section className="panel graph">
      <div className="tools">
        <h2>Impact analysis</h2>
        <select aria-label="Select root" value={selected} onChange={(e) => pick(e.target.value)}>
          {hosts.map((h) => (
            <option key={h.name}>{h.name}</option>
          ))}
        </select>
        <span>
          {seen.size - 1} dependent {seen.size === 2 ? 'service' : 'services'} · {layers.length - 1}{' '}
          {layers.length === 2 ? 'hop' : 'hops'}
        </span>
      </div>
      <div className="scroll">
        <div className="map" style={{ maxWidth: width, minWidth: width * 0.82, height }}>
          <svg
            width="100%"
            height={height}
            viewBox={'0 0 ' + width + ' ' + height}
            preserveAspectRatio="none"
          >
            {layout.flatMap((p) =>
              layout
                .filter((c) => hosts.find((h) => h.name === c.name)?.dependencies.includes(p.name))
                .map((c) => (
                  <path
                    key={p.name + '-' + c.name}
                    stroke={incident?.affected.includes(c.name) ? '#d98c54' : '#3b776f'}
                    strokeWidth={1.6}
                    fill="none"
                    d={
                      'M' +
                      (p.x + 82) +
                      ',' +
                      p.y +
                      ' C' +
                      (p.x + 139) +
                      ',' +
                      p.y +
                      ' ' +
                      (c.x - 139) +
                      ',' +
                      c.y +
                      ' ' +
                      (c.x - 82) +
                      ',' +
                      c.y
                    }
                  />
                )),
            )}
          </svg>
          {layout.map((n) => (
            <button
              className={
                'node ' +
                (n.name === selected ? 'root' : incident?.affected.includes(n.name) ? 'impacted' : '')
              }
              style={{ left: (n.x / width) * 100 + '%', top: n.y }}
              key={n.name}
              onClick={() => ctx.host(n.name)}
            >
              <Server size={16} />
              {n.name}
            </button>
          ))}
          {layers.length === 1 && <p className="noChildren">No dependent services</p>}
        </div>
      </div>
      <div className="padded">
        <h3>{incident ? 'Likely root cause · ' + selected : 'Potential impact · ' + selected}</h3>
        <p>
          {incident
            ? incident.evidence
            : 'Lines connect a prerequisite to the services that depend on it. Select a service to inspect its metrics.'}
        </p>
        {incident && (
          <button className="textBtn" onClick={() => ctx.open(incident)}>
            Open incident #{incident.id}
            <ArrowRight size={14} />
          </button>
        )}
        {!!parents.length && <p>Upstream dependencies · {parents.join(', ')}</p>}
      </div>
    </section>
  )
}
