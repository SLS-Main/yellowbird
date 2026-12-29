import { bundled, command, digest, installScript, release, secret } from './installer.ts'
import { configured, dispatch, endpoints, manage } from './endpoints.ts'
import {
  configuration,
  defaultICMP,
  ipAddress,
  actionDefinition,
  supportsHostname,
  protocols,
  requireValue,
  text,
  validateDraft,
  offlineAfter,
  type Alert,
  type Canary,
  type Draft,
  type Protocol,
  type Scan,
} from './model.ts'

export type EventMessage = Alert | { dispatch: true }
export interface Env {
  DB: D1Database
  EVENTS: Queue<EventMessage>
  ALERT_KEY?: string
  ALERT_HOSTS?: string
  LOCAL_PREVIEW?: string
  privateDestinations?: boolean
  BINARIES?: R2Bucket
  ASSETS: Fetcher
  ADMIN_HOST: string
  AGENT_HOST: string
  ACCESS_ISSUER: string
  ACCESS_AUD: string
}
const fields = `id,name,hostname,location,services,bind_ip,revision,created_at,enrolled_at,last_seen,version,architecture,applied_revision,running_services,scan_coverage,icmp,icmp_coverage`
type Row = Omit<Canary, 'services' | 'icmp'> & { services: string; icmp: string | null }
type AlertRow = Omit<Alert, 'scan' | 'icmp'> & { scan: string | null; icmp: string | null }
const unpack = (r: Row): Canary => ({
  ...r,
  services: JSON.parse(r.services),
  icmp: r.icmp ? JSON.parse(r.icmp) : defaultICMP,
})
const json = Response.json.bind(Response)

async function read(req: Request, max = 16384) {
  requireValue(req.headers.get('content-type')?.split(';')[0] === 'application/json', 'Expected JSON', 415)
  requireValue(req.body && Number(req.headers.get('content-length')) <= max, 'Invalid body length', 413)
  const reader = req.body.getReader()
  const decoder = new TextDecoder()
  let input = ''
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    max -= value.byteLength
    requireValue(max >= 0, 'Request too large', 413)
    input += decoder.decode(value, { stream: true })
  }
  try {
    return JSON.parse(input + decoder.decode())
  } catch {
    requireValue(false, 'Invalid JSON')
  }
}

export async function admin(req: Request, env: Env, email: string, local = false) {
  const { pathname, origin } = new URL(req.url)
  const db = env.DB,
    now = Date.now()
  if (req.method === 'GET' && pathname === '/api/dashboard') {
    const [fleet, alerts, open, activity] = await db.batch([
      db.prepare(`SELECT ${fields} FROM canaries ORDER BY created_at DESC`),
      db.prepare('SELECT * FROM alerts ORDER BY received_at DESC, occurred_at DESC, rowid DESC LIMIT 100'),
      db.prepare('SELECT count(*) n FROM alerts WHERE acknowledged_at IS NULL'),
      db
        .prepare(
          `SELECT received_at/3600000 AS hour, count(*) AS count FROM alerts WHERE received_at >= ? GROUP BY hour`,
        )
        .bind(now - 7 * 86400000),
    ])
    return json({
      email,
      local,
      now,
      endpoints: await endpoints(db),
      endpoints_ready: configured(env),
      canaries: (fleet.results as Row[]).map(unpack),
      alerts: (alerts.results as AlertRow[]).map((a) => ({
        ...a,
        scan: a.scan ? JSON.parse(a.scan) : null,
        icmp: a.icmp ? JSON.parse(a.icmp) : null,
      })),
      open: (open.results[0] as { n: number }).n,
      activity: activity.results,
    })
  }
  requireValue(
    req.headers.get('Origin') === origin && req.headers.get('X-Yellowbird') === '1',
    'Invalid origin',
    403,
  )
  const endpoint = pathname.match(/^\/api\/endpoints(?:\/([\w-]+)(\/test)?)?$/)
  if (endpoint)
    return manage(env, req.method, endpoint, endpoint[2] || req.method === 'DELETE' ? {} : await read(req))
  const ack = pathname.match(/^\/api\/alerts\/([\w-]+)\/([\w-]+)$/)
  if (req.method === 'POST' && ack) {
    await db
      .prepare(
        'UPDATE alerts SET acknowledged_at=?,acknowledged_by=? WHERE agent_id=? AND id=? AND acknowledged_at IS NULL',
      )
      .bind(now, email, ack[1], ack[2])
      .run()
    return json({ ok: true })
  }
  const path = pathname.match(/^\/api\/canaries(?:\/([\w-]+)(\/token|\/upgrade)?)?$/)
  requireValue(path, 'Unknown route', 404)
  const id = path[1] || crypto.randomUUID()
  if (req.method === 'DELETE' && path[1] && !path[2]) {
    await db.prepare('DELETE FROM canaries WHERE id=?').bind(id).run()
    return json({ ok: true })
  }
  const create = req.method === 'POST' && !path[1]
  const edit = req.method === 'PUT' && path[1] && !path[2]
  if (req.method === 'POST' && path[2] === '/upgrade') {
    const enrolled = await db
      .prepare('SELECT id FROM canaries WHERE id=? AND enrolled_at IS NOT NULL')
      .bind(id)
      .first()
    requireValue(enrolled, 'Select an enrolled canary to upgrade', 409)
    return json({ id, expires: null, command: await command(`https://${env.AGENT_HOST}`, id) })
  }
  const rotate = req.method === 'POST' && path[2] === '/token'
  requireValue(create || edit || rotate, 'Unknown route', 404)
  let draft: Draft | undefined
  if (!rotate) {
    const body = await read(req, 128 * 1024)
    draft = validateDraft(body)
    const { name, location, services, bind_ip } = draft
    requireValue(
      !(await db.prepare('SELECT id FROM canaries WHERE name=? AND id<>?').bind(name, id).first()),
      'Name already in use',
      409,
    )
    if (edit) {
      requireValue(Number.isInteger(body.revision), 'Missing revision')
      const { meta } = await db
        .prepare(
          `UPDATE canaries SET name=?,location=?,services=?,bind_ip=?,hostname=?,icmp=COALESCE(?,icmp),revision=revision+1 WHERE id=? AND revision=?`,
        )
        .bind(
          name,
          location,
          JSON.stringify(services),
          bind_ip,
          draft.hostname,
          body.icmp === undefined ? null : JSON.stringify(draft.icmp),
          id,
          body.revision,
        )
        .run()
      requireValue(meta.changes, 'Configuration changed. Reopen this canary.', 409)
      return json({ ok: true })
    }
    requireValue(services.length > 0, 'Select at least one service')
  }
  const token = secret('yb_'),
    hash = await digest(token),
    expires = now + 15 * 60000
  const block = await command(`https://${env.AGENT_HOST}`, id, token)
  if (draft) {
    const { name, location, services, bind_ip } = draft
    await db
      .prepare(
        `INSERT INTO canaries(id,name,location,services,bind_ip,hostname,created_at,enrollment_hash,expires_at,icmp) VALUES(?,?,?,?,?,?,?,?,?,?)`,
      )
      .bind(
        id,
        name,
        location,
        JSON.stringify(services),
        bind_ip,
        draft.hostname,
        now,
        hash,
        expires,
        JSON.stringify(draft.icmp),
      )
      .run()
  } else {
    const { meta } = await db
      .prepare('UPDATE canaries SET enrollment_hash=?,expires_at=? WHERE id=? AND enrolled_at IS NULL')
      .bind(hash, expires, id)
      .run()
    requireValue(meta.changes, 'Canary already enrolled or removed', 409)
  }
  return json({ id, expires, command: block })
}

function bearer(req: Request, prefix: string) {
  const token = req.headers.get('Authorization')?.match(/^Bearer ([a-z]+_[a-f0-9]{64})$/)?.[1]
  requireValue(token?.startsWith(prefix), 'Unauthorized', 401)
  return digest(token!)
}

export async function agents(req: Request, env: Env) {
  const path = new URL(req.url).pathname,
    now = Date.now()
  const origin = `https://${env.AGENT_HOST}`
  const db = env.DB
  if (req.method === 'GET' && path === '/install.sh')
    return new Response(installScript(origin), { headers: { 'Content-Type': 'text/plain' } })
  if (req.method === 'GET' && path.startsWith('/downloads/')) {
    const hash = path.slice('/downloads/'.length)
    requireValue(
      (env.BINARIES || bundled) && release && [release.amd64, release.arm64].includes(hash),
      'Missing release',
      404,
    )
    const object = await env.BINARIES?.get('agents/' + hash)
    const headers = { 'Content-Type': 'application/octet-stream' }
    if (object) return new Response(object.body, { headers })
    requireValue(bundled, 'Missing binary', 404)
    const asset = await env.ASSETS.fetch(new URL(path, req.url).href)
    requireValue(asset.status === 200, 'Missing binary', 404)
    return new Response(asset.body, { headers })
  }
  if (req.method === 'POST' && path === '/v1/enroll') {
    const hash = await bearer(req, 'yb_'),
      credential = secret('agent_')
    // One conditional write consumes the token, even under concurrent requests.
    const row = await db
      .prepare(
        `UPDATE canaries SET enrollment_hash=NULL,expires_at=NULL,enrolled_at=?,credential_hash=?
      WHERE enrollment_hash=? AND expires_at>? AND enrolled_at IS NULL RETURNING id`,
      )
      .bind(now, await digest(credential), hash, now)
      .first<{ id: string }>()
    requireValue(row, 'Invalid or expired enrollment token', 401)
    return json({
      version: 1,
      agent: { id: row.id, capture_bytes: 0 },
      orchestrator: { url: origin, token: credential, config_poll_interval: '30s' },
      services: [],
    })
  }
  const match = path.match(/^\/v1\/agents\/([\w-]+)\/(configuration|heartbeat|events)$/)
  requireValue(match, 'Unknown route', 404)
  const [, id, action] = match
  const hash = await bearer(req, 'agent_')
  const row = await db
    .prepare(`SELECT ${fields} FROM canaries WHERE id=? AND credential_hash=?`)
    .bind(id, hash)
    .first<Row>()
  requireValue(row, 'Unauthorized', 401)
  if (req.method === 'GET' && action === 'configuration') {
    const headers = { ETag: `"${row.revision}"` }
    if (req.headers.get('If-None-Match') === headers.ETag)
      return new Response(null, { status: 304, headers })
    return json(configuration(unpack(row)), { headers })
  }
  if (req.method === 'POST' && action === 'heartbeat') {
    const h = await read(req)
    requireValue(
      h?.agent_id === id && Number.isInteger(h.service_count) && h.service_count >= 0,
      'Invalid heartbeat',
    )
    await db
      .prepare(
        `UPDATE canaries SET last_seen=?,offline_since=NULL,version=?,architecture=?,applied_revision=?,running_services=?,scan_coverage=?,icmp_coverage=? WHERE id=?`,
      )
      .bind(
        now,
        text(h.version, 100, 'version'),
        text(h.architecture, 32, 'architecture'),
        text(h.config_revision ?? '', 64, 'revision'),
        h.service_count,
        ['syn', 'syn4', 'syn6', 'connect'].includes(h.scan_coverage) ? h.scan_coverage : null,
        ['dual', 'ipv4', 'ipv6', 'unavailable', 'disabled'].includes(h.icmp_coverage)
          ? h.icmp_coverage
          : null,
        id,
      )
      .run()
    return new Response(null, { status: 204 })
  }
  if (req.method === 'POST' && action === 'events') {
    const batch = await read(req, 8 * 1024 * 1024)
    requireValue(Array.isArray(batch) && batch.length > 0 && batch.length <= 100, 'Invalid batch')
    const canary = unpack(row)
    const items = batch.map((e) => {
      const at = Date.parse(e?.occurred_at)
      requireValue(
        e?.agent_id === id &&
          typeof e.id === 'string' &&
          /^[\w-]{1,80}$/.test(e.id) &&
          typeof e.service === 'string' &&
          (Object.hasOwn(protocols, e.service) || e.service === 'tcp' || e.service === 'icmp') &&
          actionDefinition(e.action)?.protocols.includes(e.service) &&
          Number.isFinite(at),
        'Invalid event',
      )
      const body: Alert = {
        agent_id: id,
        id: e.id,
        protocol: e.service,
        action: e.action,
        ...(e.service === 'icmp'
          ? {}
          : e.action === 'port_scan'
            ? { scan: scanContext(e.metadata) }
            : alertContext(canary, e.service, e.action, e.metadata)),
        source: text(e.remote_addr, 128, 'source'),
        destination: text(e.local_addr, 128, 'destination'),
        occurred_at: at,
        received_at: now,
        acknowledged_at: null,
        acknowledged_by: null,
      }
      if (e.service === 'icmp') {
        body.source = ipAddress(body.source)
        body.destination = ipAddress(body.destination)
        body.icmp = icmpContext(body, e.metadata)
      }
      return { body }
    })
    await env.EVENTS.sendBatch(items)
    return new Response(null, { status: 202 })
  }
  return new Response(null, { status: 405 })
}

function metric(value: unknown, max: number) {
  requireValue(
    typeof value === 'string' && /^(0|[1-9]\d{0,9})$/.test(value) && Number(value) <= max,
    'Invalid ICMP metric',
  )
  return Number(value)
}
function icmpContext(a: Alert, meta?: Record<string, unknown>): Alert['icmp'] {
  const type = metric(meta?.icmp_type, 128)
  const count = metric(meta?.icmp_count, 1_000_000_000)
  const duration_ms = metric(meta?.icmp_duration_ms, 60000)
  const v6 = a.source.includes(':')
  requireValue(
    (type === 8 || type === 13 || type === 17 || type === 128) &&
      v6 === (type === 128) &&
      v6 === a.destination.includes(':') &&
      (a.action === 'icmp_unusual') === (type === 13 || type === 17) &&
      count > 0 &&
      (count > 1 || (duration_ms === 0 && a.action !== 'icmp_probe')),
    'Invalid ICMP request summary',
  )
  return { type, count, duration_ms }
}

// Validate the snapshot reported at detection time. A queued scan may span
// services that have since been removed or moved to different ports.
export function scanContext(meta?: Record<string, unknown>): Scan {
  const {
    scan_ports: ports,
    scan_services: services,
    scan_duration_ms: duration,
    scan_connected: connected,
  } = meta ?? {}
  requireValue(
    typeof ports === 'string' &&
      ports.length <= 383 &&
      typeof services === 'string' &&
      services.length <= 383 &&
      typeof duration === 'string' &&
      /^\d{1,5}$/.test(duration) &&
      Number(duration) <= 10000 &&
      typeof connected === 'string' &&
      /^\d{1,2}$/.test(connected),
    'Invalid scan summary',
  )
  const names = services.split(',')
  const numbers = ports.split(',')
  requireValue(
    numbers.length >= 2 &&
      numbers.length <= 64 &&
      names.length === numbers.length &&
      new Set(numbers).size === numbers.length &&
      Number(connected) <= numbers.length,
    'Invalid scan targets',
  )
  const targets = numbers.map((n, i) => {
    requireValue(
      /^[1-9]\d{0,4}$/.test(n) && Number(n) <= 65535 && Object.hasOwn(protocols, names[i]),
      'Invalid scan target',
    )
    return { port: Number(n), protocol: names[i] as Protocol }
  })
  return {
    targets,
    duration_ms: Number(duration),
    connected: Number(connected),
    ...(meta?.ping_before_scan_ms !== undefined && {
      ping_before_scan_ms: metric(meta.ping_before_scan_ms, 60000),
    }),
  }
}

// Match the agent's labels against configuration. A previous revision may
// have disappeared while a batch was queued; still deliver the action.
export function alertContext(c: Canary, protocol: string, action: string, meta?: Record<string, unknown>) {
  const service = c.services.find((s) => s.type === protocol)
  const hostname = service && supportsHostname(service.type) ? service.hostname || c.hostname : undefined
  const share = service?.type === 'smb' && service.files?.length ? service.share || 'Public' : undefined
  let decoy_path: string | null = null
  let file_size: number | null = null
  const path = meta?.decoy_path
  if (service?.files && typeof path === 'string' && path.startsWith('/') && path.length <= 181) {
    const key = path.toLowerCase()
    const fileOnly = ['file_open', 'file_read', 'file_download'].includes(action)
    const dirOnly = ['share_connect', 'directory_open', 'directory_list'].includes(action)
    for (const f of service.files) {
      const configured = '/' + f.path.toLowerCase()
      if (!dirOnly && configured === key) {
        decoy_path = '/' + f.path
        const size = meta?.file_size
        if (typeof size === 'string' && /^\d{1,4}$/.test(size) && Number(size) <= 4096)
          file_size = Number(size)
        break
      }
      if (!fileOnly && (key === '/' || configured.startsWith(key + '/'))) {
        decoy_path = ('/' + f.path).slice(0, path.length)
        break
      }
    }
  }
  const method = meta?.method,
    status = meta?.status
  return {
    decoy_path,
    file_size,
    decoy_hostname: hostname && hostname === meta?.decoy_hostname ? hostname : null,
    share_name: share && share === meta?.decoy_share ? share : null,
    http_method:
      action === 'http_request' &&
      typeof method === 'string' &&
      ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE'].includes(method)
        ? method
        : null,
    http_status:
      action === 'http_request' &&
      typeof status === 'string' &&
      ['200', '403', '404', '503'].includes(status)
        ? Number(status)
        : null,
  }
}

export async function consume(batch: MessageBatch<EventMessage>, env: Env) {
  await storeEvents(batch.messages, env.DB)
  await dispatch(env)
}

export async function storeEvents(messages: readonly { body: EventMessage }[], db: D1Database) {
  const alerts = messages.map((m) => m.body).filter((a): a is Alert => 'agent_id' in a)
  if (alerts.length)
    await db.batch(
      alerts.map((a) =>
        db
          .prepare(
            `INSERT OR IGNORE INTO alerts(agent_id,id,protocol,action,source,destination,occurred_at,received_at,decoy_path,decoy_hostname,share_name,file_size,http_method,http_status,scan,icmp)
     SELECT id,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? FROM canaries WHERE id=?`,
          )
          .bind(
            a.id,
            a.protocol,
            a.action,
            a.source,
            a.destination,
            a.occurred_at,
            a.received_at,
            a.decoy_path ?? null,
            a.decoy_hostname ?? null,
            a.share_name ?? null,
            a.file_size ?? null,
            a.http_method ?? null,
            a.http_status ?? null,
            a.scan ? JSON.stringify(a.scan) : null,
            a.icmp ? JSON.stringify(a.icmp) : null,
            a.agent_id,
          ),
      ),
    )
}
export async function maintain(env: Env) {
  const now = Date.now()
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE canaries SET offline_since=? WHERE offline_since IS NULL AND COALESCE(last_seen,enrolled_at)<? ${env.LOCAL_PREVIEW ? "AND id NOT LIKE 'demo-%'" : ''}`,
    ).bind(now, now - offlineAfter),
    env.DB.prepare('UPDATE canaries SET enrollment_hash=NULL,expires_at=NULL WHERE expires_at<=?').bind(
      now,
    ),
    env.DB.prepare('DELETE FROM alerts WHERE received_at<?').bind(now - 30 * 86400000),
  ])
  await dispatch(env)
}
