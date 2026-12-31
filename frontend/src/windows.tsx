import { CalendarClock, ChevronRight, KeyRound, Monitor, ShieldCheck } from 'lucide-react'
import { stamp, type Context, type Host, type WindowsChannel } from './data'
import './windows.css'

export const eventLabels: Record<string, string> = {
  decoy: 'Decoy access',
  image_risk: 'Executable risk',
  win_security: 'Windows Security',
  win_login: 'Windows failed sign-in',
  win_defender: 'Microsoft Defender',
  win_system: 'Windows System',
  win_task: 'Scheduled task',
}

const sources: [WindowsChannel, string, string, typeof Monitor][] = [
  ['security', 'Windows Security', 'win_security', KeyRound],
  ['defender', 'Microsoft Defender', 'win_defender', ShieldCheck],
  ['system', 'System errors & services', 'win_system', Monitor],
  ['tasks', 'Scheduled tasks', 'win_task', CalendarClock],
]

export function WindowsPanel({ ctx, host }: { ctx: Context; host: Host }) {
  const feeds = host.windows!
  const browse = (kind: string) => ctx.go('Log explorer', { kind, host: host.name })
  const labels = {
    connected: 'Live',
    denied: 'Access denied',
    stale: 'Stale',
    error: 'Unavailable',
    partial: 'Partial',
  }
  return (
    <section className="windowsPanel" aria-label="Windows events">
      <div className="spread">
        <strong>Windows events</strong>
        <button className="textBtn" onClick={() => browse('windows')}>
          View logs <ChevronRight size={14} />
        </button>
      </div>
      <div className="windowsSource legendRow">
        <span>Source</span>
        <span>Status</span>
        <span>1h</span>
      </div>
      {sources.map(([key, label, kind, Icon]) => {
        const feed = feeds[key]
        const state = feed?.state ?? 'error'
        return (
          <button
            key={key}
            className="windowsSource"
            onClick={() => browse(kind)}
            title={feed?.checked ? 'Last checked ' + stamp(feed.checked) : 'Source not reporting'}
          >
            <span>
              <Icon size={15} />
              {label}
            </span>
            <span className={'feedStatus ' + state}>{labels[state]}</span>
            <b>{feed && (feed.count || state === 'connected' || state === 'partial') ? feed.count : '—'}</b>
            <ChevronRight size={14} />
          </button>
        )
      })}
      {feeds.security?.state === 'denied' && (
        <p>
          Security needs permission. Restart the agent with{' '}
          <code>{host.investigation ? '--investigate' : host.behavior ? '--behavior' : '--security'}</code>{' '}
          and approve the Windows prompt.
        </p>
      )}
      {feeds.tasks?.visible != null && (
        <small>
          Last run of {feeds.tasks.visible} visible tasks checked every 30s. Rapid repeats may appear once.
          Command lines are excluded.
        </small>
      )}
    </section>
  )
}
