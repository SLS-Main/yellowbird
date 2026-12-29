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
export type Service = { type: Protocol; port: number; banner?: string }
export type Draft = { name: string; location: string; bind_ip: string; services: Service[] }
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
}
export type Alert = {
  agent_id: string
  id: string
  protocol: Protocol | 'health'
  action: string
  source: string
  destination: string
  occurred_at: number
  received_at: number
  acknowledged_at: number | null
  acknowledged_by: string | null
}
export type Snapshot = {
  email: string
  local: boolean
  now: number
  canaries: Canary[]
  alerts: Alert[]
  open: number
  activity: { hour: number; count: number }[]
}
export type Installation = { id: string; expires: number; command: string }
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
export function validateDraft(data: Draft): Draft {
  const name = text(data?.name, 64, 'name')
  requireValue(name, 'Enter a canary name')
  const location = text(data.location, 80, 'location')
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
    const banner = text(s.banner ?? '', 200, 'banner')
    requireValue(!banner || ['http', 'https', 'ssh', 'ftp'].includes(s.type), 'Unsupported banner')
    return { type: s.type, port: s.port, ...(banner && { banner }) }
  })
  return { name, location, bind_ip, services }
}
export function configuration(c: Canary) {
  return {
    version: 1,
    revision: String(c.revision),
    capture_bytes: 0,
    services: c.services.map(({ type, port, banner }) => ({
      id: type,
      type,
      listen: `${c.bind_ip}:${port}`,
      banner,
      metadata: { location: c.location },
    })),
  }
}
