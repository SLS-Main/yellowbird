import {
  deliveryActions,
  requireValue,
  text,
  type Alert,
  type EndpointKind,
  type Presentation,
} from './model.ts'
import { bodyText, subjectText, standard, jsonAlert, type Notice } from './templates.ts'
import { DeliveryError, sendMail, type MailSettings } from './smtp.ts'

export type Destination =
  | { kind: 'smtp'; mail: MailSettings }
  | { kind: 'pagerduty'; key: string }
  | { kind: 'slack' | 'teams' | 'discord' | 'webhook'; url: string; bearer: string }

function hostname(value: unknown, privateDNS: boolean) {
  const host = text(value, 253, 'hostname').toLowerCase()
  requireValue(
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host) &&
      (privateDNS || !/\.(local|internal|localhost|lan|home|invalid|arpa)$/.test(host)),
    privateDNS ? 'Use a fully qualified DNS hostname' : 'Use a public DNS hostname',
  )
  return host
}
function address(value: unknown, privateDNS: boolean) {
  const mail = text(value, 254, 'email address')
  requireValue(
    /^[a-z0-9_+.-]{1,64}@[a-z0-9.-]+$/i.test(mail) && !mail.includes('..'),
    'Invalid email address',
  )
  hostname(mail.split('@')[1], privateDNS)
  return mail
}

export function destination(
  kind: EndpointKind,
  raw: Record<string, unknown>,
  privateDNS = false,
): Destination {
  requireValue(raw && typeof raw === 'object', 'Enter connection settings')
  if (kind === 'smtp') {
    const host = hostname(raw.host, privateDNS)
    const port = raw.port
    const username = text(raw.username, 254, 'SMTP username')
    const password = raw.password
    requireValue(port === 465 || port === 587, 'Use port 465 (TLS) or 587 (STARTTLS)')
    requireValue(
      username &&
        typeof password === 'string' &&
        password.length > 0 &&
        password.length <= 512 &&
        !/[\0\r\n]/.test(password),
      'Enter SMTP credentials',
    )
    const from = address(raw.from, privateDNS)
    const to = text(raw.to, 800, 'recipients')
      .split(',')
      .map((v) => address(v, privateDNS))
    requireValue(to.length <= 10, 'Enter at most 10 recipients')
    return { kind, mail: { host, port, username, password, from, to: [...new Set(to)] } }
  }
  if (kind === 'pagerduty') {
    const key = text(raw.key, 64, 'routing key')
    requireValue(/^[a-z0-9_-]{32}$/i.test(key), 'Enter a PagerDuty Events API v2 routing key')
    return { kind, key }
  }
  let url: URL | undefined
  try {
    url = new URL(text(raw.url, 2048, 'URL'))
  } catch {}
  requireValue(
    url && url.protocol === 'https:' && !url.port && !url.hash && !url.username && !url.password,
    'Use an HTTPS URL on port 443 without embedded credentials or a fragment',
  )
  const host = hostname(url.hostname, privateDNS)
  if (kind === 'slack')
    requireValue(
      ['hooks.slack.com', 'hooks.slack-gov.com'].includes(host) && url.pathname.startsWith('/services/'),
      'Enter a Slack incoming webhook URL',
    )
  if (kind === 'discord')
    requireValue(
      ['discord.com', 'discordapp.com'].includes(host) &&
        /^\/api\/webhooks\/\d+\/[\w.-]+$/.test(url.pathname),
      'Enter a Discord webhook URL',
    )
  if (kind === 'teams')
    requireValue(
      /\.(logic\.azure\.com|api\.powerplatform\.com|webhook\.office\.com)$/.test(host),
      'Enter a Teams workflow webhook URL',
    )
  const bearer = kind === 'webhook' ? text(raw.bearer ?? '', 1024, 'bearer token') : ''
  requireValue(!bearer || /^[\x21-\x7e]+$/.test(bearer), 'Invalid bearer token')
  return { kind, url: url.href, bearer }
}

export function notice(a: Alert, canary: string, location: string, affected: string[]): Notice {
  const { acknowledged_at, acknowledged_by, ...alert } = a
  const summary =
    a.scan?.ping_before_scan_ms != null
      ? 'reconnaissance detected'
      : (deliveryActions[a.action] ?? a.action)
  const fleet =
    affected.slice(0, 8).join(', ') + (affected.length > 8 ? ` and ${affected.length - 8} more` : '')
  return {
    id: `${a.agent_id}:${a.id}`,
    canary: fleet || canary,
    location: affected.length ? '' : location,
    priority: a.scan ? 'high' : 'normal',
    summary,
    alert,
  }
}

export function httpPayload(
  dest: Exclude<Destination, { kind: 'smtp' }>,
  notices: Notice[],
  p: Presentation = standard,
) {
  const first = notices[0]
  // Keep every summary visible when several events share a chat message.
  const limit = Math.floor(
    (dest.kind === 'discord' ? 1930 : dest.kind === 'slack' ? 2900 : 8000) / notices.length,
  )
  const body = notices
    .map((n) => deliveryText(n, p))
    .map((s) => (s.length > limit ? s.slice(0, limit - 1) + '…' : s))
    .join('\n\n')
  const heading = `Yellowbird · ${notices.length === 1 ? 'Alert' : `${notices.length} alerts`}`
  const content = p.format === 'text' ? body : `${heading}\n${body}`
  switch (dest.kind) {
    case 'webhook':
      return { event: first.alert ? 'yellowbird.alert' : 'yellowbird.test', ...first }
    case 'slack':
      return {
        text: heading,
        blocks: [{ type: 'section', text: { type: 'plain_text', text: content } }],
        unfurl_links: false,
        unfurl_media: false,
      }
    case 'discord':
      return { content: content.slice(0, 1999), allowed_mentions: { parse: [] } }
    case 'teams':
      return {
        type: 'message',
        attachments: [
          {
            contentType: 'application/vnd.microsoft.card.adaptive',
            content: {
              type: 'AdaptiveCard',
              version: '1.4',
              body: [
                { type: 'TextBlock', text: heading, weight: 'Bolder' },
                { type: 'TextBlock', text: body, wrap: true },
              ],
            },
          },
        ],
      }
    case 'pagerduty':
      return {
        routing_key: dest.key,
        event_action: 'trigger',
        dedup_key: first.id,
        payload: {
          summary: (p.format === 'text' ? body : `Yellowbird · ${first.summary} · ${first.canary}`).slice(
            0,
            512,
          ),
          source: first.canary.slice(0, 255),
          severity: first.priority === 'high' ? 'critical' : 'warning',
          custom_details: first,
        },
      }
  }
}

function deliveryText(n: Notice, p: Presentation) {
  return (n.test && p.format === 'text' ? '[TEST] ' : '') + bodyText(n, p)
}

export async function deliver(
  dest: Destination,
  notices: Notice[],
  env: { LOCAL_PREVIEW?: string; ALERT_HOSTS?: string },
  p: Presentation = standard,
) {
  // Local development can access the host LAN. Require explicit operator
  // approval before making network connections to arbitrary destinations.
  const host =
    dest.kind === 'smtp'
      ? dest.mail.host
      : dest.kind === 'pagerduty'
        ? 'events.pagerduty.com'
        : new URL(dest.url).hostname
  if (
    (env.LOCAL_PREVIEW || env.ALERT_HOSTS !== undefined) &&
    !env.ALERT_HOSTS?.split(',').some((v) => v.trim().toLowerCase() === host)
  ) {
    throw new DeliveryError('Destination host is not approved in ALERT_HOSTS')
  }
  if (dest.kind === 'smtp') {
    const subject =
      notices[0].alert && !notices[0].test
        ? `Yellowbird: ${notices.some((n) => n.priority === 'high') ? 'HIGH - ' : ''}${notices.length === 1 ? notices[0].summary : `${notices.length} alerts`}`
        : 'Yellowbird: test notification'
    const customized = subjectText(notices[0], p)
    return sendMail(
      dest.mail,
      customized ? (notices[0].test ? '[TEST] ' : '') + customized : subject,
      notices.map((n) => deliveryText(n, p)).join('\n\n'),
    )
  }
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (dest.kind === 'webhook') {
    if (dest.bearer) headers.Authorization = `Bearer ${dest.bearer}`
    headers['Idempotency-Key'] = notices[0].id
  }
  const url = dest.kind === 'pagerduty' ? 'https://events.pagerduty.com/v2/enqueue' : dest.url
  let body: string
  if (dest.kind === 'webhook' && p.format === 'text') {
    headers['Content-Type'] = 'text/plain; charset=utf-8'
    body = deliveryText(notices[0], p)
  } else if (dest.kind === 'webhook' && p.format === 'json') {
    body = JSON.stringify(jsonAlert(notices[0], p))
  } else body = JSON.stringify(httpPayload(dest, notices, p))
  const response = await fetch(url, {
    method: 'POST',
    headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(10000),
    body,
  })
  await response.body?.cancel().catch(() => {})
  if (!response.ok) throw new DeliveryError(`Delivery rejected (HTTP ${response.status})`)
}
