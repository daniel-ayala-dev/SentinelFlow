import { useCallback, useEffect, useState } from 'react'
import { BellRing, Monitor, Send, Smartphone } from 'lucide-react'
import { api, stamp, type Context } from './data'
import './notifications.css'

type Channel = 'desktop' | 'telegram'
type State = {
  enabled: boolean
  online: boolean
  paired: boolean
  pending: number
  last: null | { id: number; state: string; ts: number; incident: number | null; attempts: number }
}
type Channels = Record<Channel, State>
const states: Record<string, string> = {
  history: 'In Windows notification center',
  submitted: 'Submitted to Windows',
  accepted: 'Accepted by Telegram',
  retry: 'Retry scheduled',
  failed: 'Delivery failed',
  cancelled: 'Cancelled',
  expired: 'Expired',
  disabled: 'Blocked by Windows',
  sending: 'Sending',
  queued: 'Queued',
}

export function BackgroundAlerts({ ctx }: { ctx: Context }) {
  const [info, setInfo] = useState<Channels>()
  const [busy, setBusy] = useState<Channel>()
  const [error, setError] = useState(false)
  const refresh = useCallback(async () => {
    try {
      setInfo(await api<Channels>('notifications'))
      setError(false)
    } catch {
      setError(true)
    }
  }, [])
  useEffect(() => {
    refresh()
    const id = setInterval(refresh, 4000)
    return () => clearInterval(id)
  }, [refresh])
  async function change(name: Channel, test: boolean) {
    if (!info || busy) return
    setBusy(name)
    try {
      if (test) {
        await api('notifications/' + name + '/test', 'POST')
        ctx.notice('Test queued for ' + (name === 'desktop' ? 'Windows' : 'Telegram'))
      } else await api('notifications/' + name, 'PATCH', { enabled: !info[name].enabled })
      await refresh()
    } catch {
      ctx.notice('Check the background connection and wait ten seconds before retrying.')
    } finally {
      setBusy(undefined)
    }
  }
  return (
    <section className="panel padded deliveries" aria-label="Background alerts">
      <h2 className="row">
        <BellRing size={18} />
        Background alerts
      </h2>
      <p>Receive new agent incidents with the dashboard closed. Lab simulations stay in the dashboard.</p>
      {error && <p className="red">Delivery status unavailable.</p>}
      {info &&
        (['desktop', 'telegram'] as Channel[]).map((n) => {
          const s = info[n],
            phone = n === 'telegram',
            paired = !phone || s.paired
          const ready = s.online && s.enabled && paired
          const title = phone ? 'Telegram' : 'Windows desktop'
          const badge = !s.online
            ? 'Worker offline'
            : !paired
              ? 'Pairing required'
              : s.enabled
                ? 'Enabled'
                : 'Paused'
          return (
            <div className="deliveryRow" key={n}>
              <div className="deliveryBadge">{phone ? <Smartphone size={18} /> : <Monitor size={18} />}</div>
              <div className="deliveryInfo">
                <div className="row">
                  <strong>{title}</strong>
                  <span className={ready ? 'available' : ''}>{badge}</span>
                </div>
                <small>
                  {s.last
                    ? (s.last.incident ? '#' + s.last.incident : 'Test') +
                      ' · ' +
                      (states[s.last.state] || s.last.state) +
                      ' · ' +
                      stamp(s.last.ts)
                    : 'No delivery attempts yet'}
                  {s.pending ? ' · ' + s.pending + ' pending' : ''}
                </small>
                {!s.online && <small>Run start-notifications.cmd on the monitored PC.</small>}
                {phone && !s.paired && (
                  <small>Open pair-telegram.cmd on your PC to verify a private chat.</small>
                )}
              </div>
              <div className="row">
                <button
                  className="secondary"
                  disabled={!ready || !!busy}
                  aria-label={'Test ' + title}
                  onClick={() => change(n, true)}
                >
                  <Send size={14} />
                  Test
                </button>
                <button
                  className="secondary"
                  aria-label={(s.enabled ? 'Pause ' : 'Enable ') + title}
                  disabled={!paired || !!busy}
                  onClick={() => change(n, false)}
                >
                  {s.enabled ? 'Pause' : 'Enable'}
                </button>
              </div>
            </div>
          )
        })}
      <p>
        Telegram receives the incident number, severity and alert type. Telegram acceptance confirms
        submission to the chat. Phone display depends on device settings. Pausing cancels queued messages.
      </p>
    </section>
  )
}
