import { useId, useState } from 'react'
import {
  ArrowDownRight,
  ArrowUpRight,
  Maximize2,
  Activity,
  Server,
  ShieldAlert,
  ScanLine,
} from 'lucide-react'
import { aggregate, colors, fmt, levels, time, type Context, type Data } from './data'

function path(values: number[], max: number, w: number, h: number, min = 0) {
  const points = values.map((v, i) => [
    (w * i) / Math.max(1, values.length - 1),
    h - (h * (v - min)) / (max - min || 1),
  ])
  // Cubic control points stay inside each segment to avoid overshooting extremes.
  return points.reduce((s, [x, y], i) => {
    if (!i) return 'M0 ' + y
    const [px, py] = points[i - 1],
      dx = (x - px) * 0.36
    return s + ' C' + (px + dx) + ' ' + py + ',' + (x - dx) + ' ' + y + ',' + x + ' ' + y
  }, '')
}
export function Spark({ values, color }: { values: number[]; color: string }) {
  const id = useId()
  const line = path(values, Math.max(...values), 110, 33, Math.min(...values))
  return (
    <svg className="spark" viewBox="-2 -4 114 48" preserveAspectRatio="none" aria-hidden>
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
          <stop stopColor={color} stopOpacity=".28" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={line + ' L110 44 H0Z'} fill={'url(#' + id + ')'} />
      <path
        d={line}
        stroke={color}
        strokeWidth="1.8"
        fill="none"
        strokeLinecap="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  )
}
function Compare({ now, previous, hours }: { now: number; previous: number; hours: number }) {
  const change = previous ? ((now - previous) / previous) * 100 : 0
  const Icon = change >= 0 ? ArrowUpRight : ArrowDownRight
  return previous ? (
    <>
      <b className={change >= 0 ? 'mint' : 'blue'}>
        <Icon size={14} />
        {Math.abs(change).toFixed(1)}%
      </b>{' '}
      vs prev. {hours}h
    </>
  ) : (
    <>Last {hours}h</>
  )
}

export function Cards({ data: d, go }: Context) {
  const { events, active, anomalies, online } = aggregate(d)
  const group = (key: 'incidents' | 'anomalies' | 'cpu' | 'system') => {
    const span = Math.ceil(d.series.length / 28)
    return d.series
      .filter((_, i) => i % span === 0)
      .map((_, i) => {
        const p = d.series.slice(i * span, (i + 1) * span)
        return p.reduce((v, x) => v + x[key] + (key === 'system' ? x.security : 0), 0) / p.length
      })
  }
  const cards = [
    {
      label: 'Monitored hosts',
      icon: Server,
      color: '#31dbb0',
      value: d.hosts.length,
      series: group('cpu'),
      tip: 'Peak CPU usage',
      sub: (
        <>
          <b className="mint">{online} online</b>
          <span className="bullet">·</span>
          {d.hosts.length - online} offline
        </>
      ),
      click: () => go('Infrastructure'),
    },
    {
      label: 'Active incidents',
      icon: ShieldAlert,
      color: '#ff677d',
      value: active.length,
      series: group('incidents'),
      tip: 'New incidents',
      sub: (
        <>
          <b className="red">{active.filter((i) => i.severity === 'Critical').length} critical</b>
          <span className="bullet">·</span>
          {active.filter((i) => i.severity === 'High').length} high
        </>
      ),
      click: () => go('Incidents', { status: 'Active' }),
    },
    {
      label: 'Events processed',
      icon: Activity,
      color: '#629efe',
      value: events,
      series: group('system'),
      tip: 'Event volume',
      sub: <Compare now={events} previous={d.previous.events} hours={d.hours} />,
      click: () => go('Log explorer'),
    },
    {
      label: 'Anomalies detected',
      icon: ScanLine,
      color: '#af8aff',
      value: anomalies,
      series: group('anomalies'),
      tip: 'Anomalous samples',
      sub: <Compare now={anomalies} previous={d.previous.anomalies} hours={d.hours} />,
      click: () => go('Log explorer', { kind: 'anomalies' }),
    },
  ]
  return (
    <div className="kpis">
      {cards.map(({ icon: Icon, ...c }) => (
        <button key={c.label} className="panel kpi" onClick={c.click}>
          <div className="row">
            <Icon color={c.color} size={18} />
            {c.label}
          </div>
          <div className="amount">{fmt(c.value)}</div>
          <div className="caption">{c.sub}</div>
          <div title={c.tip + ' · last ' + d.hours + 'h'} className="sparkbox">
            <Spark values={c.series} color={c.color} />
          </div>
        </button>
      ))}
    </div>
  )
}

export function Timeline({ data, expand }: { data: Data; expand?: () => void }) {
  const id = useId()
  const [hover, point] = useState(-1)
  const [hidden, hide] = useState('')
  const series = data.series
  const items = [
    { key: 'system', label: 'System', color: '#32dfb6' },
    { key: 'security', label: 'Security', color: '#aa88ff' },
  ] as const
  const lines = items.filter((i) => i.key !== hidden)
  const max = Math.max(4, ...lines.flatMap((i) => series.map((p) => p[i.key])))
  const unit = max <= 12 ? 1 : max <= 40 ? 5 : max <= 200 ? 10 : max <= 500 ? 25 : 50
  const step = Math.ceil(max / 4 / unit) * unit
  const stamp = (i: number) => time(data.now - data.hours * 3600 * (1 - i / (series.length - 1)))
  const x = (hover / (series.length - 1)) * 100
  return (
    <section className="panel activity">
      <div className="panelHead">
        <h2>Event activity</h2>
        <div className="legend">
          {items.map((i) => (
            <button
              key={i.key}
              aria-pressed={hidden !== i.key}
              onClick={() => hide(hidden === i.key ? '' : i.key)}
            >
              <i style={{ background: i.color }} />
              {i.label}
            </button>
          ))}
          {expand && (
            <button className="icon" onClick={expand} title="Expand chart">
              <Maximize2 size={15} />
            </button>
          )}
        </div>
      </div>
      <div
        className="plot"
        onPointerMove={(e) => {
          const rect = e.currentTarget.getBoundingClientRect()
          point(
            Math.max(
              0,
              Math.min(
                series.length - 1,
                Math.round(((e.clientX - rect.left) / rect.width) * (series.length - 1)),
              ),
            ),
          )
        }}
        onPointerLeave={() => point(-1)}
      >
        {[4, 3, 2, 1, 0].map((v) => (
          <div className="gridline" key={v} style={{ bottom: v * 25 + '%' }}>
            <span>{fmt(v * step)}</span>
          </div>
        ))}
        <svg
          role="img"
          aria-label="System and security events by time"
          viewBox="0 0 900 220"
          preserveAspectRatio="none"
        >
          {lines.map((i) => {
            const p = path(
              series.map((a) => a[i.key]),
              4 * step,
              900,
              220,
            )
            return (
              <g key={i.key}>
                <defs>
                  <linearGradient id={id + i.key} x1="0" y1="0" x2="0" y2="1">
                    <stop stopColor={i.color} stopOpacity=".27" />
                    <stop offset="1" stopColor={i.color} stopOpacity=".015" />
                  </linearGradient>
                </defs>
                <path d={p + ' L900 220 H0Z'} fill={'url(#' + id + i.key + ')'} />
                <path
                  d={p}
                  fill="none"
                  stroke={i.color}
                  strokeWidth="2"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                  vectorEffect="non-scaling-stroke"
                />
              </g>
            )
          })}
        </svg>
        <div className="ticks">
          {Array.from({ length: 7 }, (_, i) => (
            <span key={i}>{i === 6 ? 'Now' : stamp(((series.length - 1) * i) / 6)}</span>
          ))}
        </div>
        {series[hover] && (
          <div className="marker" style={{ left: x + '%' }}>
            {lines.map((i) => (
              <i
                key={i.key}
                style={{ background: i.color, bottom: (series[hover][i.key] / (4 * step)) * 100 + '%' }}
              />
            ))}
            <div className={'tip ' + (x > 60 ? 'left' : '')}>
              <strong>{stamp(hover)}</strong>
              {lines.map((i) => (
                <div className="row" key={i.key}>
                  <i style={{ background: i.color }} />
                  {i.label}
                  <b>{series[hover][i.key]}</b>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  )
}

export function Severity({ data, go }: Context) {
  const { active } = aggregate(data)
  const [hover, point] = useState(-1)
  let offset = 0
  const segments = levels.map((label, i) => {
    const count = active.filter((x) => x.severity === label).length
    const length = active.length ? (100 * count) / active.length : 0
    offset += length
    return {
      label,
      color: colors[i],
      count,
      length,
      offset: offset - length,
      click: () => go('Incidents', { status: 'Active', severity: label }),
    }
  })
  return (
    <section className="panel severity">
      <div className="panelHead">
        <h2>Incidents by severity</h2>
      </div>
      <div className="severityBody">
        <div className="ring">
          <svg viewBox="0 0 180 180" aria-label="Active incidents by severity">
            <circle cx="90" cy="90" r="76" fill="none" stroke="var(--border)" strokeWidth="17" />
            {segments.map(
              (s, i) =>
                s.count > 0 && (
                  <circle
                    key={s.label}
                    cx="90"
                    cy="90"
                    r="76"
                    pathLength="100"
                    fill="none"
                    stroke={s.color}
                    strokeWidth={hover === i ? 21 : 17}
                    strokeDasharray={
                      Math.max(0.1, s.length - (s.length === 100 ? 0 : Math.min(0.95, s.length / 5))) + ' 100'
                    }
                    strokeDashoffset={-s.offset}
                    transform="rotate(-90 90 90)"
                    onPointerEnter={() => point(i)}
                    onPointerLeave={() => point(-1)}
                    onClick={s.click}
                  />
                ),
            )}
          </svg>
          <div>
            <strong>{hover < 0 ? active.length : segments[hover].count}</strong>
            {hover < 0 ? 'Active' : levels[hover]}
          </div>
        </div>
        <div className="severityList">
          {segments.map((s, i) => (
            <button
              key={s.label}
              onClick={s.click}
              onPointerEnter={() => point(i)}
              onPointerLeave={() => point(-1)}
            >
              <i style={{ background: s.color }} />
              {s.label}
              <strong>{s.count}</strong>
            </button>
          ))}
        </div>
      </div>
    </section>
  )
}
