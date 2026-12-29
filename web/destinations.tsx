import { useState } from 'react'
import {
  Mail,
  Webhook,
  Hash,
  MessagesSquare,
  MessageCircle,
  PhoneCall,
  Send,
  Pencil,
  Trash2,
  Plus,
} from 'lucide-react'
import {
  endpointKinds,
  deliveryActions,
  type Endpoint,
  type EndpointKind,
  type Snapshot,
} from '../worker/model'
import { ago, request } from './api'
import type { Modal } from './dialogs'
import { AlertTemplate } from './template'

const icons = {
  smtp: Mail,
  webhook: Webhook,
  slack: Hash,
  teams: MessagesSquare,
  discord: MessageCircle,
  pagerduty: PhoneCall,
}
const kinds = Object.keys(endpointKinds) as EndpointKind[]
const hints = {
  smtp: 'Send email through a TLS mail server',
  webhook: 'Post JSON to an HTTPS receiver',
  slack: 'Notify a channel via incoming webhook',
  teams: 'Send a card to a Teams workflow',
  discord: 'Post to a channel webhook',
  pagerduty: 'Trigger an incident via Events API v2',
}
function label(action: string) {
  const name = deliveryActions[action] ?? action
  return name[0].toUpperCase() + name.slice(1)
}

export function Destinations({
  data,
  open,
  refresh,
}: {
  data: Snapshot
  open: (modal: Modal) => void
  refresh: () => Promise<void>
}) {
  const [testing, test] = useState('')
  const [feedback, setFeedback] = useState<{ id: string; revision: number; error?: string }>()
  async function send(e: Endpoint) {
    if (e.kind === 'pagerduty' && !confirm('This test will trigger a real PagerDuty incident. Continue?'))
      return
    test(e.id)
    setFeedback(undefined)
    try {
      await request(`endpoints/${e.id}/test`, 'POST')
      setFeedback({ id: e.id, revision: e.revision })
    } catch (err) {
      setFeedback({ id: e.id, revision: e.revision, error: (err as Error).message })
    } finally {
      await refresh()
      test('')
    }
  }
  return (
    <>
      <p className="delivery-note">
        Send new alerts from every canary to your team, even when the dashboard is closed.
      </p>
      {!data.endpoints_ready ? (
        <div className="warning">
          Set the server’s ALERT_KEY secret to protect connection settings before adding destinations.
        </div>
      ) : (
        data.local && (
          <div className="warning">
            Local preview: anyone with dashboard access can manage destinations. Approve receiver hostnames
            in ALERT_HOSTS before testing. Use test credentials only.
          </div>
        )
      )}
      {data.endpoints.length > 0 && (
        <section className="panel receivers">
          {data.endpoints.map((e) => {
            const Icon = icons[e.kind]
            const result = feedback?.id === e.id && feedback.revision === e.revision ? feedback : undefined
            return (
              <article key={e.id}>
                <span className="receiver-icon">
                  <Icon />
                </span>
                <div>
                  <h2>
                    {e.name}
                    <span className={e.enabled ? 'on' : ''}>{e.enabled ? 'Enabled' : 'Paused'}</span>
                  </h2>
                  <p>
                    {endpointKinds[e.kind]} ·{' '}
                    {e.format === 'json' ? 'SIEM JSON · ' : e.format === 'text' ? 'Custom text · ' : ''}
                    {e.actions.length === 0
                      ? 'All alerts'
                      : e.actions.length <= 2
                        ? e.actions.map(label).join(', ')
                        : `${e.actions.length} actions`}
                  </p>
                  <p>
                    Last sent: {ago(e.last_sent, data.now)} · {e.pending} queued{' '}
                    {e.failed > 0 && <strong className="danger"> · {e.failed} failed</strong>}
                  </p>
                  {e.last_error && e.last_error !== result?.error && (
                    <p className="danger">
                      {e.last_error} · {ago(e.last_attempt, data.now)}
                    </p>
                  )}
                  {result && (
                    <p role="status" className={result.error ? 'danger' : 'test-sent'}>
                      {result.error ?? 'Test accepted by the destination.'}
                    </p>
                  )}
                </div>
                <div className="receiver-actions">
                  <button disabled={!!testing || !data.endpoints_ready} onClick={() => send(e)}>
                    <Send />
                    {testing === e.id ? 'Sending…' : 'Send test'}
                  </button>
                  <button onClick={() => open({ kind: 'endpoint', endpoint: e })}>
                    <Pencil />
                    Edit
                  </button>
                  <button
                    className="danger"
                    aria-label={`Delete ${e.name}`}
                    onClick={() => open({ kind: 'removeEndpoint', endpoint: e })}
                  >
                    <Trash2 />
                  </button>
                </div>
              </article>
            )
          })}
        </section>
      )}
      <h2>{data.endpoints.length ? 'Add another destination' : 'Choose a destination'}</h2>
      <div className="providers">
        {kinds.map((kind) => {
          const Icon = icons[kind]
          return (
            <button
              className="panel"
              key={kind}
              disabled={!data.endpoints_ready}
              onClick={() => open({ kind: 'endpoint', provider: kind })}
            >
              <span className="receiver-icon">
                <Icon />
              </span>
              <span>
                {endpointKinds[kind]}
                <small>{hints[kind]}</small>
              </span>
              <Plus />
            </button>
          )
        })}
      </div>
    </>
  )
}

function Connection({ kind }: { kind: EndpointKind }) {
  if (kind === 'smtp')
    return (
      <>
        <div className="fields">
          <label>
            SMTP host
            <input required name="host" placeholder="smtp.example.org" />
          </label>
          <label>
            Transport
            <select name="port">
              <option value="465">TLS · 465</option>
              <option value="587">STARTTLS · 587</option>
            </select>
          </label>
          <label>
            SMTP username
            <input required name="username" autoComplete="off" />
          </label>
          <label>
            SMTP password
            <input required name="password" type="password" autoComplete="new-password" />
          </label>
        </div>
        <label>
          Sender email
          <input required type="email" name="from" />
        </label>
        <label>
          Recipients (up to 10, comma-separated)
          <input required type="email" multiple name="to" />
        </label>
      </>
    )
  if (kind === 'pagerduty')
    return (
      <>
        <label>
          Events API v2 routing key
          <input required type="password" name="key" autoComplete="new-password" />
        </label>
        <p>Each alert triggers an incident. Sending a test also triggers an incident.</p>
      </>
    )
  return (
    <>
      <label>
        {kind === 'teams' ? 'Workflow webhook URL' : 'Webhook URL'}
        <input required name="url" type="password" placeholder="https://…" autoComplete="new-password" />
      </label>
      {kind === 'webhook' && (
        <label>
          Bearer token (optional)
          <input name="bearer" type="password" autoComplete="new-password" />
        </label>
      )}
    </>
  )
}

export function DestinationForm({
  endpoint,
  provider,
  busy,
  run,
  close,
}: {
  endpoint?: Endpoint
  provider?: EndpointKind
  busy: boolean
  run: (fn: () => Promise<void>) => Promise<void>
  close: () => void
}) {
  const [kind, setKind] = useState<EndpointKind>(endpoint?.kind ?? provider ?? 'smtp')
  const [replace, setReplace] = useState(!endpoint)
  const [selected, setSelected] = useState(!!endpoint?.actions.length)
  return (
    <form
      className="delivery-form"
      autoComplete="off"
      onSubmit={(event) => {
        event.preventDefault()
        const fields = new FormData(event.currentTarget)
        run(async () => {
          const actions = selected ? fields.getAll('action') : []
          if (selected && !actions.length) throw Error('Choose at least one action or select All alerts.')
          fields.delete('action')
          const { name, enabled, format, template, subject, ...connection } = Object.fromEntries(fields)
          await request(endpoint ? `endpoints/${endpoint.id}` : 'endpoints', endpoint ? 'PUT' : 'POST', {
            name,
            kind,
            format,
            template,
            subject,
            enabled: !!enabled,
            actions,
            revision: endpoint?.revision,
            connection: replace
              ? { ...connection, port: kind === 'smtp' ? Number(connection.port) : undefined }
              : undefined,
          })
          close()
        })
      }}
    >
      <div className="fields">
        <label>
          Destination name
          <input
            required
            name="name"
            maxLength={64}
            defaultValue={endpoint?.name}
            placeholder="Security team"
          />
        </label>
        <label>
          Type
          <select
            value={kind}
            disabled={!!endpoint}
            onChange={(e) => setKind(e.target.value as EndpointKind)}
          >
            {kinds.map((k) => (
              <option key={k} value={k}>
                {endpointKinds[k]}
              </option>
            ))}
          </select>
        </label>
      </div>
      {endpoint && (
        <label>
          <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} /> Replace
          connection settings
        </label>
      )}
      {endpoint && replace && (
        <p className="warning">
          Replacing the connection clears queued and failed deliveries for this destination.
        </p>
      )}
      {replace && <Connection key={kind} kind={kind} />}
      <p>Connection settings are encrypted and hidden after saving.</p>
      <label>
        Send notifications for
        <select
          value={selected ? 'selected' : 'all'}
          onChange={(e) => setSelected(e.target.value === 'selected')}
        >
          <option value="all">All alerts</option>
          <option value="selected">Selected actions</option>
        </select>
      </label>
      {selected && (
        <div className="delivery-filters">
          {Object.keys(deliveryActions)
            .sort((a, b) => label(a).localeCompare(label(b)))
            .map((action) => (
              <label key={action}>
                <input
                  type="checkbox"
                  name="action"
                  value={action}
                  defaultChecked={endpoint?.actions.includes(action)}
                />
                {label(action)}
              </label>
            ))}
        </div>
      )}
      <AlertTemplate key={`template-${kind}`} kind={kind} endpoint={endpoint} />
      <label>
        <input type="checkbox" name="enabled" defaultChecked={endpoint?.enabled ?? true} /> Enable delivery
      </label>
      <p>
        Paused destinations can receive tests. They skip new alerts and hold previously queued alerts until
        enabled.
      </p>
      <footer>
        <button type="button" disabled={busy} onClick={close}>
          Cancel
        </button>
        <button className="primary" disabled={busy}>
          {endpoint ? 'Save changes' : 'Save destination'}
        </button>
      </footer>
    </form>
  )
}
