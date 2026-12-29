import type { Env } from './api.ts'
import { deliver, destination, notice, type Destination } from './delivery.ts'
import { deliveryActions, endpointKinds, requireValue, text, type Endpoint, type Alert } from './model.ts'
import { DeliveryError } from './smtp.ts'
import { example, presentation, standard } from './templates.ts'

type Stored = Pick<Endpoint, 'id' | 'kind' | 'revision' | 'format' | 'template' | 'subject'> & {
  sealed: string
}
const utf8 = new TextEncoder()
export const configured = (env: Env) => /^[a-f0-9]{64}$/i.test(env.ALERT_KEY ?? '')

async function key(env: Env) {
  requireValue(configured(env), 'Set the ALERT_KEY secret before configuring destinations', 503)
  const bytes = Uint8Array.from(env.ALERT_KEY!.match(/../g)!, (pair) => parseInt(pair, 16))
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt'])
}
async function seal(env: Env, id: string, value: Destination) {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const additionalData = utf8.encode(`${id}:${value.kind}`)
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData },
    await key(env),
    utf8.encode(JSON.stringify(value)),
  )
  return btoa(String.fromCharCode(...iv, ...new Uint8Array(encrypted)))
}
async function unseal(env: Env, e: Stored): Promise<Destination> {
  try {
    const bytes = Uint8Array.from(atob(e.sealed), (c) => c.charCodeAt(0))
    const additionalData = utf8.encode(`${e.id}:${e.kind}`)
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData },
      await key(env),
      bytes.slice(12),
    )
    return JSON.parse(new TextDecoder().decode(plaintext))
  } catch {
    throw new DeliveryError('Cannot read connection settings. Check ALERT_KEY or replace the connection.')
  }
}

export async function endpoints(db: D1Database): Promise<Endpoint[]> {
  const rows = await db
    .prepare(
      `SELECT e.id,name,kind,enabled,revision,actions,format,template,subject,last_attempt,last_error,last_sent,
    count(CASE WHEN attempts<5 THEN 1 END) pending,count(CASE WHEN attempts>=5 THEN 1 END) failed
    FROM alert_endpoints e LEFT JOIN alert_deliveries d ON d.endpoint_id=e.id
    GROUP BY e.id ORDER BY name`,
    )
    .all<Omit<Endpoint, 'actions' | 'enabled'> & { actions: string; enabled: number }>()
  return rows.results.map((row) => ({ ...row, enabled: !!row.enabled, actions: JSON.parse(row.actions) }))
}
const failure = (error: unknown) =>
  error instanceof DeliveryError
    ? error.message
    : 'Connection failed. Check the destination and TLS settings.'
function record(db: D1Database, endpoint: Stored, error: string | null) {
  const now = Date.now()
  return db
    .prepare(
      `UPDATE alert_endpoints SET last_attempt=?,last_error=?,last_sent=coalesce(?,last_sent)
    WHERE id=? AND revision=?`,
    )
    .bind(now, error, error ? null : now, endpoint.id, endpoint.revision)
}

export async function manage(
  env: Env,
  method: string,
  path: RegExpMatchArray,
  body: Record<string, unknown>,
) {
  const db = env.DB
  const id = path[1] || crypto.randomUUID()
  if (method === 'DELETE' && path[1] && !path[2]) {
    await db.prepare('DELETE FROM alert_endpoints WHERE id=?').bind(id).run()
    return Response.json({ ok: true })
  }
  if (method === 'POST' && path[2] === '/test') {
    const now = Date.now()
    const current = await db
      .prepare(
        `UPDATE alert_endpoints SET tested_at=? WHERE id=? AND (tested_at IS NULL OR tested_at<=?)
       RETURNING id,kind,sealed,revision,format,template,subject`,
      )
      .bind(now, id, now - 10000)
      .first<Stored>()
    requireValue(current, 'Refresh and wait 10 seconds between tests', 429)
    let error = null
    try {
      await deliver(
        await unseal(env, current),
        [
          current.format !== 'default'
            ? example('file_download', now, `test-${crypto.randomUUID()}`)
            : {
                id: `test-${crypto.randomUUID()}`,
                canary: 'Yellowbird',
                location: '',
                summary: 'Test notification',
                priority: 'normal',
                alert: null,
              },
        ],
        env,
        current,
      )
    } catch (e) {
      error = failure(e)
    }
    await record(db, current, error).run()
    requireValue(!error, error ?? '', 502)
    return Response.json({ ok: true })
  }
  const create = method === 'POST' && !path[1]
  requireValue(create || (method === 'PUT' && path[1] && !path[2]), 'Unknown route', 404)
  const name = text(body?.name, 64, 'destination name')
  const { kind, enabled, actions, connection, revision } = body
  requireValue(
    name && typeof kind === 'string' && Object.hasOwn(endpointKinds, kind) && typeof enabled === 'boolean',
    'Enter a name and valid destination type',
  )
  requireValue(
    Array.isArray(actions) &&
      actions.length <= Object.keys(deliveryActions).length &&
      actions.every((a) => typeof a === 'string' && Object.hasOwn(deliveryActions, a)),
    'Invalid alert filter',
  )
  const filter = JSON.stringify([...new Set(actions)])
  const output = body.format === undefined ? null : presentation(kind as Endpoint['kind'], body)
  const sealed =
    create || connection !== undefined
      ? await seal(
          env,
          id,
          destination(
            kind as Endpoint['kind'],
            connection as Record<string, unknown>,
            env.privateDestinations,
          ),
        )
      : null
  requireValue(
    !(await db.prepare('SELECT id FROM alert_endpoints WHERE name=? AND id<>?').bind(name, id).first()),
    'Destination name already in use',
    409,
  )
  if (create) {
    const { format, template, subject } = output ?? standard
    const result = await db
      .prepare(
        `INSERT INTO alert_endpoints(id,name,kind,enabled,actions,sealed,format,template,subject)
       SELECT ?,?,?,?,?,?,?,?,? WHERE (SELECT count(*) FROM alert_endpoints)<12`,
      )
      .bind(id, name, kind, +enabled, filter, sealed, format, template, subject)
      .run()
    requireValue(result.meta.changes, 'Up to 12 destinations are supported', 409)
  } else {
    requireValue(Number.isInteger(revision), 'Missing revision')
    const result = await db
      .prepare(
        `UPDATE alert_endpoints SET name=?,enabled=?,actions=?,sealed=coalesce(?,sealed),
      format=coalesce(?,format),template=coalesce(?,template),subject=coalesce(?,subject),
      last_attempt=CASE WHEN ? IS NULL THEN last_attempt END,last_sent=CASE WHEN ? IS NULL THEN last_sent END,
      last_error=CASE WHEN ? IS NULL THEN last_error END,revision=revision+1 WHERE id=? AND revision=? AND kind=?`,
      )
      .bind(
        name,
        +enabled,
        filter,
        sealed,
        output?.format ?? null,
        output?.template ?? null,
        output?.subject ?? null,
        sealed,
        sealed,
        sealed,
        id,
        revision,
        kind,
      )
      .run()
    requireValue(result.meta.changes, 'Destination changed. Refresh and try again.', 409)
  }
  return Response.json({ id })
}

type Job = Omit<Alert, 'scan' | 'icmp'> & {
  scan: string | null
  icmp: string | null
  name: string
  location: string
  affected: string
  endpoint_id: string
  delivery_id: number
  attempts: number
}
function format(job: Job) {
  const { name, location, affected, endpoint_id, delivery_id, attempts, scan, icmp, ...alert } = job
  return notice(
    { ...alert, scan: scan && JSON.parse(scan), icmp: icmp && JSON.parse(icmp) },
    name,
    location,
    JSON.parse(affected),
  )
}

// Claim work atomically. If the worker exits before recording a result the
// lease expires and a later invocation can safely reclaim the rows.
export async function dispatch(env: Env) {
  if (!configured(env)) return
  const db = env.DB
  const lease = crypto.randomUUID(),
    now = Date.now()
  const { meta } = await db
    .prepare(
      `UPDATE alert_deliveries SET lease=?,due=? WHERE rowid IN (
    SELECT d.rowid FROM alert_deliveries d JOIN alert_endpoints e ON e.id=d.endpoint_id
    WHERE attempts<5 AND due<=? AND enabled=1 ORDER BY due,d.rowid LIMIT 16)`,
    )
    .bind(lease, now + 240000, now)
    .run()
  if (!meta.changes) return
  const [jobs, settings] = await db.batch([
    db
      .prepare(
        `SELECT a.*,c.name,c.location,d.rowid delivery_id,d.attempts,d.endpoint_id,
      (SELECT json_group_array(coalesce(m.name,'Removed canary')) FROM json_each(a.icmp,'$.agents') j LEFT JOIN canaries m ON m.id=j.value) affected
      FROM alert_deliveries d JOIN alerts a ON a.agent_id=d.agent_id AND a.id=d.alert_id
      JOIN canaries c ON c.id=a.agent_id WHERE d.lease=? ORDER BY d.rowid`,
      )
      .bind(lease),
    db
      .prepare(
        `SELECT id,kind,revision,sealed,format,template,subject FROM alert_endpoints WHERE enabled=1 AND id IN
      (SELECT endpoint_id FROM alert_deliveries WHERE lease=?)`,
      )
      .bind(lease),
  ])
  const work = (settings.results as Stored[]).map((endpoint) => async () => {
    const rows = (jobs.results as Job[]).filter((j) => j.endpoint_id === endpoint.id)
    const separate = ['webhook', 'pagerduty'].includes(endpoint.kind) || !!endpoint.subject
    const groups = separate ? rows.map((j) => [j]) : [rows]
    let dest: Destination | undefined
    for (const group of groups) {
      let error = null
      try {
        dest ??= await unseal(env, endpoint)
        await deliver(dest, group.map(format), env, endpoint)
      } catch (e) {
        error = failure(e)
      }
      const ids = JSON.stringify(group.map((j) => j.delivery_id))
      const where = `WHERE lease=? AND rowid IN (SELECT value FROM json_each(?))`
      const finish = error
        ? db
            .prepare(
              `UPDATE alert_deliveries SET lease=NULL,attempts=attempts+1,
        due=?+60000*(1 << attempts) ${where}`,
            )
            .bind(Date.now(), lease, ids)
        : db.prepare(`DELETE FROM alert_deliveries ${where}`).bind(lease, ids)
      await db.batch([finish, record(db, endpoint, error)])
      // Avoid hammering the same provider during an outage.
      if (error && separate) {
        await db
          .prepare('UPDATE alert_deliveries SET lease=NULL,due=? WHERE lease=? AND endpoint_id=?')
          .bind(Date.now() + 60000, lease, endpoint.id)
          .run()
        break
      }
    }
  })
  await Promise.all(
    Array.from({ length: Math.min(4, work.length) }, async () => {
      while (work.length) await work.shift()!()
    }),
  )
  if (meta.changes === 16) await env.EVENTS.send({ dispatch: true }, { delaySeconds: 2 })
}
