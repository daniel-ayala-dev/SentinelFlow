import { ArrowRight, MemoryStick } from 'lucide-react'
import { stamp, type MemoryFinding, type Context, type Incident } from './data'
import './memory.css'

function size(mib: number) {
  return mib < 1024 ? mib + ' MiB' : (mib / 1024).toFixed(2) + ' GiB'
}

export function MemoryPanel({
  reading: m,
  ctx,
  related,
  saved = false,
}: {
  reading: MemoryFinding
  ctx: Context
  related?: Incident
  saved?: boolean
}) {
  const top = m.apps[0]
  return (
    <section className={'memoryPanel' + (m.high ? ' pressure' : '')} aria-label="Memory investigation">
      <div className="memoryHeading">
        <MemoryStick size={17} />
        {saved ? 'Last profiled alert' : 'Memory investigation'}
        <strong>{m.percent}%</strong>
      </div>
      <small>
        {stamp(m.ts)} · {size(m.available_mib)} available of {size(m.total_mib)}
      </small>
      <h3>{m.title}</h3>
      {!m.high && m.steps.length > 0 && <small>Below the 90% alert threshold · Monitoring only</small>}
      <p>{m.summary}</p>
      <div className="memoryGroups">
        {m.apps.map((app) => (
          <div key={app.name} className="memoryApp">
            <div>
              <bdi>{app.name}</bdi>
              {app.count > 1 && <small title={app.count + ' processes'}>×{app.count}</small>}
            </div>
            <div aria-hidden="true">
              <span style={{ width: (100 * app.mib) / top.mib + '%' }} />
            </div>
            <strong>{size(app.mib)}</strong>
          </div>
        ))}
        <small>Private RAM by process group · Up to five largest</small>
        {m.trend && (
          <small>
            <bdi>{top.name}</bdi> · {m.trend.delta_mib > 0 ? '+' : ''}
            {m.trend.delta_mib} MiB over {m.trend.seconds}s
          </small>
        )}
      </div>
      {m.wsl && (
        <div className="vmReading">
          <strong>Inside WSL</strong>
          <span>
            {size(m.wsl.cache_mib)} file cache · {size(m.wsl.inactive_mib)} inactive file pages
          </span>
          <span>
            {size(m.wsl.available_mib)} available to Linux of {size(m.wsl.total_mib)}
          </span>
          <small>These figures overlap with WSL memory above.</small>
        </div>
      )}
      {m.steps.length > 0 && (
        <>
          <h4>{m.high ? 'Recommended checks' : 'If usage rises again'}</h4>
          <ol>
            {m.steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        </>
      )}
      {related && (
        <button className="textBtn" onClick={() => ctx.open(related)}>
          Review memory incident #{related.id} <ArrowRight size={14} />
        </button>
      )}
    </section>
  )
}
