import actions from '../internal/events/actions.json' with { type: 'json' }

export const actionLabels = Object.values(actions)
  .map(({ label }) => label)
  .sort()

export const endpointKinds = {
  smtp: 'Email (SMTP)',
  webhook: 'HTTPS webhook',
  slack: 'Slack',
  teams: 'Microsoft Teams',
  discord: 'Discord',
  pagerduty: 'PagerDuty',
} as const
export type EndpointKind = keyof typeof endpointKinds
export const deliveryActions: Record<string, string> = {
  ...Object.fromEntries(Object.entries(actions).map(([key, item]) => [key, item.label])),
  offline: 'canary offline',
  network_discovery: 'network discovery detected',
}
export type Presentation = {
  format: 'default' | 'text' | 'json'
  template: string
  subject: string
}
export type Endpoint = Presentation & {
  id: string
  name: string
  kind: EndpointKind
  actions: string[]
  enabled: boolean
  revision: number
  last_sent: number | null
  last_attempt: number | null
  last_error: string | null
  pending: number
  failed: number
}

export function actionDefinition(action: unknown) {
  return typeof action === 'string' && Object.hasOwn(actions, action)
    ? actions[action as keyof typeof actions]
    : undefined
}

export const protocols = {
  http: ['HTTP', 8080],
  https: ['HTTPS', 8443],
  ssh: ['SSH', 2222],
  ftp: ['FTP', 2121],
  smb: ['SMB', 4450],
  rdp: ['RDP', 3389],
  mysql: ['MySQL', 3306],
  mssql: ['MS SQL', 1433],
} as const
export type Protocol = keyof typeof protocols
export type ICMPPolicy = {
  enabled: boolean
  threshold: number
  window_seconds: number
  trusted_ips: string[]
}
export const defaultICMP: ICMPPolicy = { enabled: true, threshold: 3, window_seconds: 10, trusted_ips: [] }
export function ipAddress(value: unknown): string {
  const ip = text(value, 45, 'IP address')
  if (ip.includes(':') && /^[0-9a-f:.]+$/i.test(ip)) {
    try {
      return new URL(`https://[${ip}]/`).hostname.slice(1, -1)
    } catch {
      /* invalid IPv6 */
    }
  }
  const parts = ip.split('.')
  requireValue(
    parts.length === 4 && parts.every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255),
    'Enter a valid IPv4 or IPv6 address',
  )
  return ip
}
export function validateICMP(p: ICMPPolicy = defaultICMP): ICMPPolicy {
  requireValue(typeof p?.enabled === 'boolean', 'Invalid ICMP setting')
  requireValue(
    Number.isInteger(p.threshold) && p.threshold >= 2 && p.threshold <= 1000,
    'ICMP threshold must be between 2 and 1000',
  )
  requireValue(
    Number.isInteger(p.window_seconds) && p.window_seconds >= 2 && p.window_seconds <= 60,
    'ICMP window must be between 2 and 60 seconds',
  )
  requireValue(
    Array.isArray(p.trusted_ips) && p.trusted_ips.length <= 64,
    'Enter up to 64 trusted monitoring IPs',
  )
  return {
    enabled: p.enabled,
    threshold: p.threshold,
    window_seconds: p.window_seconds,
    trusted_ips: [...new Set(p.trusted_ips.map(ipAddress))],
  }
}
export type DecoyFile = { path: string; content: string; modified?: string }
export type Service = {
  type: Protocol
  port: number
  banner?: string
  hostname?: string
  files?: DecoyFile[]
  share?: string
  page?: { title?: string; message?: string; status?: number }
  tls_name?: string
  server_version?: string
  rdp_security?: string
}
export type Draft = {
  icmp?: ICMPPolicy
  name: string
  location: string
  hostname?: string
  bind_ip: string
  services: Service[]
}
export type Canary = Draft & {
  id: string
  revision: number
  created_at: number
  enrolled_at: number | null
  last_seen: number | null
  version: string | null
  architecture: string | null
  applied_revision: string | null
  running_services: number | null
  scan_coverage?: 'connect' | 'syn' | 'syn4' | 'syn6' | null
  icmp_coverage?: 'disabled' | 'dual' | 'ipv4' | 'ipv6' | 'unavailable' | null
}
export type Scan = {
  ping_before_scan_ms?: number
  targets: { port: number; protocol: Protocol }[]
  duration_ms: number
  connected: number
}
export type Alert = {
  agent_id: string
  id: string
  protocol: Protocol | 'health' | 'tcp' | 'icmp'
  icmp?: { type: 8 | 13 | 17 | 128; count: number; duration_ms: number; agents?: string[] } | null
  action: string
  scan?: Scan | null
  decoy_path?: string | null
  decoy_hostname?: string | null
  share_name?: string | null
  file_size?: number | null
  http_method?: string | null
  http_status?: number | null
  source: string
  destination: string
  occurred_at: number
  received_at: number
  acknowledged_at: number | null
  acknowledged_by: string | null
}
export type Snapshot = {
  endpoints: Endpoint[]
  endpoints_ready: boolean
  email: string
  local: boolean
  now: number
  canaries: Canary[]
  alerts: Alert[]
  open: number
  activity: { hour: number; count: number }[]
}
export type Installation = { id: string; expires: number | null; command: string }
export const offlineAfter = 120_000
export function status(c: Canary, now: number) {
  if (!c.enrolled_at) return 'Pending'
  if (now - (c.last_seen || c.enrolled_at) > offlineAfter) return 'Offline'
  return c.last_seen ? 'Online' : 'Connecting'
}
export class Problem extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}
export function requireValue(ok: unknown, message: string, code = 400): asserts ok {
  if (!ok) throw new Problem(code, message)
}
export function text(value: unknown, max: number, field: string): string {
  requireValue(
    typeof value === 'string' && value.length <= max && !/[\x00-\x1f\x7f]/.test(value),
    `Invalid ${field}`,
  )
  return value.trim()
}
const validName = (v: string) => /^[A-Za-z0-9_][A-Za-z0-9_. ()-]{0,63}$/.test(v) && !/[. ]$/.test(v)
export const byteSize = (v: string) => new TextEncoder().encode(v).length
function content(value: string, max: number, label: string) {
  requireValue(
    typeof value === 'string' && !value.includes('\0') && byteSize(value) <= max,
    `${label} must be text up to ${max} bytes`,
  )
  return value
}

export function supportsHostname(type: Protocol) {
  return ['http', 'https', 'ftp', 'smb', 'ssh'].includes(type)
}
export function validateHostname(value: unknown) {
  const host = text(value ?? '', 253, 'hostname')
  requireValue(
    !host || host.split('.').every((label) => /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label)),
    'Enter a hostname such as files-01.example.test',
  )
  return host
}
export function greeting(type: Protocol, banner: string, host: string) {
  const line =
    banner || (type === 'ftp' ? '220 FTP Server ready.' : 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6')
  if (!host) return line
  if (line.includes('{hostname}')) return line.replaceAll('{hostname}', host)
  return type === 'ftp' ? `220 ${host} ${line.replace(/^220 /, '')}` : `${line} ${host}`
}
export function validateService(s: Service, inherited = ''): Service {
  const { type, port } = s
  const service: Service = { type, port }
  const banner = text(s.banner ?? '', 200, 'banner')
  requireValue(!banner || ['http', 'https', 'ssh', 'ftp'].includes(type), 'Unsupported banner')
  if (banner) service.banner = banner
  const override = validateHostname(s.hostname)
  if (override) {
    requireValue(supportsHostname(type), 'This service does not advertise a hostname')
    service.hostname = override
  }
  if ((type === 'ftp' || type === 'ssh') && (override || inherited)) {
    requireValue(
      byteSize(greeting(type, banner, override || inherited)) <= (type === 'ssh' ? 253 : 510),
      `Shorten the ${protocols[type][0]} greeting or hostname`,
    )
  }
  if (s.files !== undefined) {
    requireValue(
      ['ftp', 'smb'].includes(type) && Array.isArray(s.files) && s.files.length <= 16,
      'FTP and SMB support up to 16 files each',
    )
    const files = new Set<string>(),
      folders = new Set<string>()
    let bytes = 0
    const items = s.files.map((file, i) => {
      const label = `${protocols[type][0]} file ${i + 1}`
      const path = text(file?.path, 180, `${label} path`)
      const parts = path.split('/')
      requireValue(
        parts.length <= 4 && parts.every(validName),
        `${label}: use a filename and up to three folders. Start each name with a letter, digit or underscore.`,
      )
      const key = path.toLowerCase()
      for (let j = 1; j < parts.length; j++) {
        const dir = parts.slice(0, j).join('/').toLowerCase()
        requireValue(!files.has(dir), `${label}: ${dir} is already a file`)
        folders.add(dir)
      }
      requireValue(!files.has(key) && !folders.has(key), `${label}: duplicate or conflicting path ${path}`)
      files.add(key)
      const body = content(file.content, 4096, label)
      bytes += byteSize(body)
      requireValue(bytes <= 16384, `${protocols[type][0]} file contents exceed 16 KiB`)
      const modified = text(file.modified ?? '', 10, 'modification date')
      if (modified)
        requireValue(
          /^\d{4}-\d\d-\d\d$/.test(modified) &&
            modified >= '1980-01-01' &&
            Number.isFinite(Date.parse(modified)) &&
            new Date(modified).toISOString().startsWith(modified),
          `${label}: enter a valid date from 1980 onward`,
        )
      return { path, content: body, ...(modified && { modified }) }
    })
    if (items.length) service.files = items
  }
  const share = text(s.share ?? '', 64, 'share name')
  if (share) {
    requireValue(
      type === 'smb' && service.files && validName(share),
      'Use a valid SMB share name and add at least one file',
    )
    service.share = share
  }
  if (s.page !== undefined) {
    requireValue(
      (type === 'http' || type === 'https') &&
        s.page &&
        typeof s.page === 'object' &&
        !Array.isArray(s.page),
      'Invalid page settings',
    )
    const title = content(text(s.page.title ?? '', 160, 'page title'), 160, 'Page title')
    const message = content(s.page.message ?? '', 4096, 'Page message')
    const status = s.page.status ?? 200
    requireValue([200, 403, 404, 503].includes(status), 'Invalid HTTP status')
    if (title || message || status !== 200) service.page = { title, message, status }
  }
  const host = validateHostname(s.tls_name)
  if (host) {
    requireValue(type === 'https', 'Certificate name requires HTTPS')
    service.tls_name = host
  }
  const version = text(s.server_version ?? '', 63, 'database version')
  if (version) {
    requireValue(
      (type === 'mysql' && /^[0-9][a-zA-Z0-9._+-]{0,62}$/.test(version)) ||
        (type === 'mssql' && /^\d{1,2}\.\d{1,2}\.\d{1,4}$/.test(version)),
      `Invalid ${protocols[type][0]} version`,
    )
    service.server_version = version
  }
  const security = text(s.rdp_security ?? '', 3, 'RDP security')
  if (security) {
    requireValue(type === 'rdp' && ['tls', 'nla'].includes(security), 'Invalid RDP security requirement')
    service.rdp_security = security
  }
  return service
}

export function validateDraft(data: Draft): Draft {
  const name = text(data?.name, 64, 'name')
  requireValue(name, 'Enter a canary name')
  const location = text(data.location, 80, 'location')
  const hostname = validateHostname(data.hostname)
  const bind_ip = text(data.bind_ip, 15, 'bind address')
  const parts = bind_ip.split('.')
  requireValue(
    parts.length === 4 && parts.every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255),
    'Enter a valid IPv4 address',
  )
  requireValue(Array.isArray(data.services) && data.services.length <= 8, 'Invalid services')
  const ports = new Set<number>(),
    kinds = new Set<string>()
  const services = data.services.map((s) => {
    requireValue(
      typeof s?.type === 'string' && Object.hasOwn(protocols, s.type) && !kinds.has(s.type),
      'Invalid or duplicate service',
    )
    requireValue(
      Number.isInteger(s.port) && s.port > 0 && s.port <= 65535 && !ports.has(s.port),
      'Ports must be unique and between 1 and 65535',
    )
    kinds.add(s.type)
    ports.add(s.port)
    return validateService(s, hostname)
  })
  return { name, location, hostname, bind_ip, services, icmp: validateICMP(data.icmp) }
}
export function configuration(c: Canary) {
  return {
    version: 1,
    revision: String(c.revision),
    capture_bytes: 0,
    // Agents predating ICMP reject unknown fields. New agents use the same defaults.
    ...(c.icmp && JSON.stringify(c.icmp) !== JSON.stringify(defaultICMP) && { icmp: c.icmp }),
    services: c.services.map(({ type, port, banner, ...settings }) => ({
      id: type,
      type,
      listen: `${c.bind_ip}:${port}`,
      banner,
      ...(c.hostname && supportsHostname(type) && { hostname: c.hostname }),
      ...settings,
      metadata: { location: c.location },
    })),
  }
}
