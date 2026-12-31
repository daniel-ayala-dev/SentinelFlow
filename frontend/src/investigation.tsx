import { useEffect, useState } from 'react'
import { ArrowRight, ShieldCheck, ChevronRight, FileSearch } from 'lucide-react'
import { api, stamp, type Context, type Host, type ProgramImage, type Incident } from './data'
import './investigation.css'

type Row = { ts: number; id: number; link: string; message: string; anomaly: boolean }
type Evidence = {
  ts: number
  link: string
  app?: string
  parent?: string
  image?: ProgramImage
  timeline: Row[]
}
const labels: Record<string, string> = {
  valid: 'Valid embedded signature',
  no_embedded: 'No embedded signature',
  mismatch: 'Signature mismatch',
  unverified: 'Trust not verified',
  skipped: 'Above size limit',
}
const states: Record<string, string> = {
  starting: 'Waiting for reader',
  armed: 'Armed',
  missing: 'Check decoy files',
  rules: 'Check audit rules',
  policy: 'Check audit policy',
  stale: 'Stale',
  error: 'Reader error',
}
const riskTypes = ['binary_network', 'binary_mismatch', 'decoy_folder', 'decoy_read', 'security_cluster']

function ImageFacts({ image: i }: { image: ProgramImage }) {
  return (
    <div className="imageFacts">
      <strong>{i.app}</strong> · {i.location}
      <span className={i.signature === 'valid' ? 'good' : i.risk ? 'behaviorWarn' : ''}>
        {labels[i.signature]}
      </span>
      <div className="caseNumbers">
        <span>
          <b>{i.tcp ?? '—'}</b>TCP
        </span>
        <span>
          <b>{i.ram}</b>RAM · MiB
        </span>
        <span>
          <b>{i.cpu == null ? '—' : i.cpu + '%'}</b>CPU
        </span>
        <span>
          <b>{i.count}</b>Processes
        </span>
      </div>
      {i.sha256 && (
        <details>
          <summary>SHA-256</summary>
          <code>{i.sha256}</code>
        </details>
      )}
      <small>
        Non-loopback TCP sessions and working set at sampling time. Embedded checks use local trust data.
        Catalog signatures are separate.
      </small>
    </div>
  )
}

function Timeline({ rows }: { rows: Row[] }) {
  if (!rows.length) return <p>No matching activity in this window.</p>
  return (
    <div className="caseTrail">
      {rows.map((r) => (
        <div key={r.id}>
          <small title={stamp(r.ts)}>
            {stamp(r.ts).slice(-8)} ·{' '}
            {r.link === 'audit'
              ? 'Direct record'
              : r.link === 'name'
                ? 'Same program name'
                : 'Nearby on this PC'}
          </small>
          <div className={r.anomaly ? 'behaviorWarn' : ''}>{r.message}</div>
        </div>
      ))}
    </div>
  )
}

function ProgramHistory({ name }: { name: string }) {
  const [rows, setRows] = useState<Row[]>()
  const [failed, fail] = useState(false)
  useEffect(() => {
    let cancelled = false
    api<Row[]>('programs?app=' + encodeURIComponent(name))
      .then((v) => {
        if (!cancelled) setRows(v)
      })
      .catch(() => {
        if (!cancelled) fail(true)
      })
    return () => {
      cancelled = true
    }
  }, [name])
  return (
    <>
      <h4>Same name · Last hour</h4>
      <small>Name matches can include other copies of a program.</small>
      {rows ? <Timeline rows={rows} /> : <p>{failed ? 'Activity unavailable.' : 'Loading…'}</p>}
    </>
  )
}

export function InvestigationPanel({ ctx, host }: { ctx: Context; host: Host }) {
  const b = host.investigation!
  const [query, search] = useState('')
  const [selected, choose] = useState<ProgramImage>()
  const [limit, more] = useState(6)
  const visible = b.images.filter((i) =>
    (i.app + ' ' + i.location + ' ' + (i.sha256 || '')).toLowerCase().includes(query.trim().toLowerCase()),
  )
  const active = ctx.data.incidents.filter(
    (i) => i.host === host.name && riskTypes.includes(i.kind) && i.status !== 'Resolved',
  )
  const latest = b.recent[0]
  const current =
    selected &&
    b.images.find(
      (i) => i.app === selected.app && i.sha256 === selected.sha256 && i.location === selected.location,
    )
  return (
    <section className="behaviorPanel investigation" aria-label="Security investigation">
      <div className="spread">
        <div className="row">
          <ShieldCheck size={17} />
          <strong>Decoy protection</strong>
        </div>
        <span className={b.state === 'armed' ? 'good' : ''} title={b.checked ? stamp(b.checked) : undefined}>
          ● {states[b.state] || 'Unavailable'}
        </span>
      </div>
      <div className="decoyPath">
        <strong>Access Keys</strong>
        <small>api-keys.txt · passwords.txt</small>
      </div>
      {b.state !== 'armed' && (
        <p className="behaviorWarn">
          Access alerts are unavailable. Check the investigation agent and Windows permissions.
        </p>
      )}
      {!!b.dropped && (
        <p className="behaviorWarn">{b.dropped} access records skipped. Check Windows Security.</p>
      )}
      {latest ? (
        <div className="lastAccess">
          <small>Last access · {stamp(latest.ts)}</small>
          {latest.message}
        </div>
      ) : (
        <small>No decoy access recorded in 24 hours.</small>
      )}
      <button className="textBtn" onClick={() => ctx.go('Log explorer', { host: host.name, kind: 'decoy' })}>
        View access log <ArrowRight size={13} />
      </button>
      {active.map((i) => (
        <button key={i.id} className="behaviorCase" onClick={() => ctx.open(i)}>
          #{i.id} · {i.title}
          <ChevronRight size={14} />
        </button>
      ))}
      <div className="spread reviewTitle">
        <div className="row">
          <FileSearch size={16} />
          <strong>Program inspection</strong>
        </div>
        <span className={b.fresh ? 'good' : ''}>
          {b.fresh ? b.images.length + ' of ' + b.total : b.scanned ? 'Stale' : 'Scanning'}
        </span>
      </div>
      {b.scanned && <small>Last scan · {stamp(b.scanned)}</small>}
      <details>
        <summary>Inspect programs ({b.images.length})</summary>
        <input
          aria-label="Search inspected programs"
          placeholder="Program, location or SHA-256"
          value={query}
          onChange={(e) => {
            search(e.target.value)
            more(6)
            choose(undefined)
          }}
        />
        {!visible.length && <p>No matches.</p>}
        {visible.slice(0, limit).map((i, n) => (
          <button className="reviewRow" key={n} onClick={() => choose(i)}>
            <span>
              <b>{i.app}</b>
              <small className={i.risk ? 'behaviorWarn' : ''}>
                {labels[i.signature]} · {i.location}
              </small>
            </span>
            <ChevronRight size={13} />
          </button>
        ))}
        {limit < visible.length && (
          <button className="textBtn" onClick={() => more(limit + 12)}>
            Show more
          </button>
        )}
        {selected && (
          <div className="reviewSelected">
            {!current && <small>Previous snapshot</small>}
            <ImageFacts image={current || selected} />
            <ProgramHistory name={selected.app} key={selected.app} />
          </div>
        )}
      </details>
    </section>
  )
}

export function EvidencePanel({ incident, revision }: { incident: Incident; revision: number }) {
  const [details, set] = useState<Evidence>()
  const [failed, fail] = useState(false)
  const live = Math.abs(Date.now() / 1000 - incident.updated) < 150 ? revision : 0
  useEffect(() => {
    let cancelled = false
    api<Evidence>('investigations/' + incident.id)
      .then((v) => {
        if (!cancelled) {
          set(v)
          fail(false)
        }
      })
      .catch(() => {
        if (!cancelled) fail(true)
      })
    return () => {
      cancelled = true
    }
  }, [incident.id, incident.updated, live])
  if (failed) return <p>Case evidence unavailable.</p>
  if (!details) return <p>Loading evidence…</p>
  return (
    <section className="behaviorPanel investigation" aria-label="Correlated activity">
      <div className="spread">
        <strong>Correlated activity</strong>
        <span>± 2 minutes</span>
      </div>
      {details.app && (
        <p>
          {details.parent ? details.parent + ' → ' : ''}
          {details.app} · {stamp(details.ts)}
        </p>
      )}
      {details.image && (
        <>
          <small>
            {details.link === 'process'
              ? 'Matched by process ID, name and start time'
              : details.link === 'name'
                ? 'Possible match by name only'
                : 'Observed executable'}
          </small>
          <ImageFacts image={details.image} />
        </>
      )}
      <Timeline rows={details.timeline} />
      <p>
        Nearby events show timing on this PC. Verify the process and original records before attributing a
        cause.
      </p>
    </section>
  )
}
