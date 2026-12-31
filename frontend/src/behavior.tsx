import { Activity, ArrowRight, ChevronRight } from 'lucide-react'
import { stamp, type Context, type Host } from './data'
import './behavior.css'

export const behaviorLabels: Record<string, string> = {
  process_start: 'Process start',
  task_launch: 'Task activity',
  launch_change: 'Startup changes',
}
const labels = {
  connected: 'Live',
  waiting: 'Starting',
  sampled: 'Sampling',
  stale: 'Stale',
  error: 'Unavailable',
  partial: 'Partial',
}
const rules = ['process_chain', 'process_burst', 'process_shift', 'launch_change', 'launch_script']
export function BehaviorPanel({ ctx, host }: { ctx: Context; host: Host }) {
  const b = host.behavior!
  const open = ctx.data.incidents.filter(
    (i) => i.host === host.name && rules.includes(i.kind) && i.status !== 'Resolved',
  )
  const logs = (kind: string) => ctx.go('Log explorer', { host: host.name, kind })
  return (
    <section className="behaviorPanel" aria-label="Program behavior">
      <div className="spread">
        <div className="row">
          <Activity size={17} />
          <strong>Program behavior</strong>
        </div>
        <span
          className={b.state === 'connected' ? 'good' : ''}
          title={b.checked ? stamp(b.checked) : 'Waiting for first report'}
        >
          ● {labels[b.state]}
        </span>
      </div>
      <div className="behaviorTotals">
        <button onClick={() => logs('process_start')}>
          <b>{b.programs}</b>Apps seen · 14d
        </button>
        <button onClick={() => logs('task_launch')}>
          <b>{b.tasks}</b>Tasks tracked
        </button>
        <button onClick={() => logs('launch_change')}>
          <b>{b.startup}</b>Startup items
        </button>
      </div>
      {b.state === 'sampled' && (
        <p className="behaviorWarn">Sampling visible processes once a second. Short runs may be missed.</p>
      )}
      {b.state !== 'connected' && b.state !== 'sampled' && (
        <p className="behaviorWarn">Process starts are not reporting. Check the Windows permission prompt.</p>
      )}
      {b.scan_state !== 'connected' && (
        <p className="behaviorWarn">
          Startup inventory · {labels[b.scan_state]}. Last complete inventory shown when available.
        </p>
      )}
      {b.dropped > 0 && <p className="behaviorWarn">{b.dropped} starts skipped since the agent started.</p>}
      {open.map((i) => (
        <button key={i.id} className="behaviorCase" onClick={() => ctx.open(i)}>
          #{i.id} · {i.title} <ChevronRight size={14} />
        </button>
      ))}
      <div className="spread">
        <h4>Recent activity</h4>
        <button className="textBtn" onClick={() => logs('behavior')}>
          View all <ArrowRight size={13} />
        </button>
      </div>
      {b.recent.length === 0 && <p>Waiting for the next program start or startup change.</p>}
      {b.recent.slice(0, 3).map((r) => {
        const [subject, ...why] = r.message.split(' · ')
        return (
          <div className="behaviorItem" key={r.id}>
            <time title={stamp(r.ts)}>{stamp(r.ts).slice(-8)}</time>
            <div>
              <bdi>{subject}</bdi>
              <small className={r.anomaly ? 'behaviorWarn' : ''}>{why.join(' · ')}</small>
            </div>
          </div>
        )
      })}
      <details>
        <summary>Automatic scripts ({b.scripts.length}) &amp; detection rules</summary>
        {b.scripts.map((s) => (
          <div key={s.source + s.ref} className="scriptPlan">
            <span>
              <bdi>{s.app}</bdi> · {s.mode} · {s.enabled ? 'Configured' : 'Disabled'}
            </span>
            <small>
              {s.source} · {s.ref}
            </small>
          </div>
        ))}
        <p>
          Program starts show parent → child. A first sighting is informational. Rules check changed startup
          commands, rapid repeats and unexpected command interpreters.
        </p>
        <p>
          New parent and unusual time checks start after 8 launches across 3 days per application. Task runs
          show the configured action. Command text is excluded.
        </p>
        {b.scanned > 0 && <small>Last full inventory · {stamp(b.scanned)}</small>}
      </details>
      <button className="textBtn" onClick={() => logs('behavior_alert')}>
        Behavior alerts <ArrowRight size={13} />
      </button>
    </section>
  )
}
