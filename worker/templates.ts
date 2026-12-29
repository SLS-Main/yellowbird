import { requireValue, type Alert, type Presentation, type EndpointKind } from './model.ts'

export type Notice = {
  id: string
  canary: string
  location: string
  summary: string
  priority: 'high' | 'normal'
  alert: Omit<Alert, 'acknowledged_by' | 'acknowledged_at'> | null
  test?: boolean
}
export const standard: Presentation = { format: 'default', template: '', subject: '' }

function targets(a: Notice['alert']) {
  return a?.scan?.targets.map((t) => `${t.protocol}:${t.port}`).join(', ')
}

export function message(n: Notice) {
  const a = n.alert
  const lines = [
    `${n.priority === 'high' ? 'HIGH · ' : ''}${n.canary}${n.location ? ` (${n.location})` : ''} · ${n.summary}`,
  ]
  if (a) {
    lines.push(
      [a.protocol.toUpperCase(), a.source, a.destination && `→ ${a.destination}`].filter(Boolean).join(' '),
    )
    if (a.scan) {
      lines.push(targets(a)!, `${a.scan.duration_ms} ms · accepted on ${a.scan.connected} ports`)
      if (a.scan.ping_before_scan_ms != null)
        lines.push(`Ping ${a.scan.ping_before_scan_ms} ms before scan`)
    }
    if (a.icmp) lines.push(`ICMP type ${a.icmp.type} · ${a.icmp.count} requests · ${a.icmp.duration_ms} ms`)
    lines.push(
      [
        a.decoy_hostname,
        a.share_name,
        a.decoy_path,
        a.file_size != null ? `${a.file_size} bytes` : '',
        a.http_method,
        a.http_status,
      ]
        .filter(Boolean)
        .join(' · '),
    )
    lines.push(new Date(a.occurred_at).toISOString())
  }
  return lines.filter(Boolean).join('\n')
}

// One allowlist drives both the editor and server-side substitution.
const fields = {
  message,
  canary: (n) => n.canary,
  location: (n) => n.location,
  summary: (n) => n.summary,
  priority: (n) => n.priority,
  protocol: (n) => n.alert?.protocol.toUpperCase(),
  action: (n) => n.alert?.action,
  source: (n) => n.alert?.source,
  destination: (n) => n.alert?.destination,
  occurred_at: (n) => n.alert && new Date(n.alert.occurred_at).toISOString(),
  received_at: (n) => n.alert && new Date(n.alert.received_at).toISOString(),
  agent_id: (n) => n.alert?.agent_id,
  alert_id: (n) => n.alert?.id,
  delivery_id: (n) => n.id,
  decoy_hostname: (n) => n.alert?.decoy_hostname,
  share_name: (n) => n.alert?.share_name,
  decoy_path: (n) => n.alert?.decoy_path,
  file_size: (n) => n.alert?.file_size,
  http_method: (n) => n.alert?.http_method,
  http_status: (n) => n.alert?.http_status,
  scan_targets: (n) => targets(n.alert),
  scan_duration_ms: (n) => n.alert?.scan?.duration_ms,
  connected: (n) => n.alert?.scan?.connected,
  ping_before_scan_ms: (n) => n.alert?.scan?.ping_before_scan_ms,
  icmp_type: (n) => n.alert?.icmp?.type,
  icmp_count: (n) => n.alert?.icmp?.count,
  icmp_duration_ms: (n) => n.alert?.icmp?.duration_ms,
} satisfies Record<string, (n: Notice) => string | number | null | undefined>
export const variables = Object.keys(fields)
const token = /{{\s*([a-zA-Z0-9_]+)\s*}}/g

function validate(source: unknown, max: number): asserts source is string {
  requireValue(
    typeof source === 'string' && source.length <= max && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(source),
    `Use up to ${max} characters in the template`,
  )
  const rest = source.replace(token, (_, name: string) => {
    requireValue(Object.hasOwn(fields, name), `Unknown variable: {{${name}}}`)
    return ''
  })
  requireValue(
    !rest.includes('{{') && !rest.includes('}}'),
    'Use double braces around a variable, like {{canary}}.',
  )
}
export function presentation(kind: EndpointKind, input: Record<string, unknown>): Presentation {
  const { format, template = '', subject = '' } = input
  if (format === 'default') return standard
  requireValue(format === 'text' || (kind === 'webhook' && format === 'json'), 'Invalid alert format')
  validate(template, 2048)
  validate(subject, 180)
  requireValue(format !== 'text' || template.trim(), 'Enter a message template')
  requireValue(
    !subject || (kind === 'smtp' && !/[\r\n]/.test(subject)),
    'Only email supports a single-line subject',
  )
  return { format, template, subject }
}

export function render(source: string, n: Notice) {
  // Values are inserted once, even when an alert contains literal braces.
  return source.replace(token, (_, name: string) => String(fields[name as keyof typeof fields](n) ?? ''))
}
export function bodyText(n: Notice, p: Presentation) {
  const rendered = p.template && render(p.template, n)
  return rendered.trim() ? rendered : message(n)
}
export function subjectText(n: Notice, p: Presentation) {
  return render(p.subject, n)
    .replace(/[\r\n\t]+/g, ' ')
    .trim()
    .slice(0, 240)
}
export function jsonAlert(n: Notice, p: Presentation) {
  return {
    ...n.alert,
    event: n.test ? 'yellowbird.test' : 'yellowbird.alert',
    delivery_id: n.id,
    canary: n.canary,
    location: n.location,
    summary: n.summary,
    priority: n.priority,
    ...(p.template ? { message: bodyText(n, p) } : {}),
  }
}

export function example(type = 'file_download', at = Date.UTC(2026, 0, 1, 12), id = 'example-1'): Notice {
  const base = {
    agent_id: 'example',
    id,
    occurred_at: at,
    received_at: at,
    source: '192.0.2.10',
    destination: '192.0.2.20',
  }
  const n: Notice = {
    id: `example:${id}`,
    test: true,
    canary: 'files-01',
    location: 'London',
    priority: 'normal',
    summary: 'file downloaded',
    alert: {
      ...base,
      protocol: 'smb',
      action: 'file_download',
      share_name: 'Finance',
      decoy_hostname: 'files-01.example.org',
      decoy_path: '/Reports/April.csv',
      file_size: 2048,
    },
  }
  if (type === 'port_scan')
    return {
      ...n,
      priority: 'high',
      summary: 'reconnaissance detected',
      alert: {
        ...base,
        protocol: 'tcp',
        action: type,
        scan: {
          targets: [
            { protocol: 'ssh', port: 22 },
            { protocol: 'http', port: 80 },
          ],
          duration_ms: 90,
          connected: 1,
          ping_before_scan_ms: 500,
        },
      },
    }
  if (type === 'icmp_probe')
    return {
      ...n,
      summary: 'ICMP probing detected',
      alert: { ...base, protocol: 'icmp', action: type, icmp: { type: 8, count: 3, duration_ms: 2050 } },
    }
  if (type === 'http_request')
    return {
      ...n,
      summary: 'request',
      alert: {
        ...base,
        protocol: 'https',
        action: type,
        http_method: 'GET',
        http_status: 200,
        decoy_hostname: 'files-01.example.org',
      },
    }
  if (type === 'offline')
    return {
      ...n,
      summary: 'canary offline',
      alert: { ...base, protocol: 'health', action: type, source: '', destination: '' },
    }
  return n
}
