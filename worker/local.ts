// Local preview entry point only. Never deploy this module.
import worker, { route, respond } from './index.ts'
import { protocols, requireValue, type Protocol } from './model.ts'
import { maintain, type Env } from './api.ts'

const examples: [string, string, Protocol[]][] = [
  ['prod-web-01', 'US East', ['http', 'https', 'ssh']],
  ['db-primary', 'US West', ['mysql', 'mssql', 'ssh']],
  ['office-nas', 'London HQ', ['smb', 'ftp', 'ssh']],
  ['edge-gateway', 'Frankfurt', ['http', 'https', 'ssh', 'rdp']],
  ['staging-api', 'US East', ['http', 'ssh']],
  ['finance-sql', 'London HQ', ['mssql', 'rdp']],
  ['dev-jumpbox', 'US West', ['ssh', 'rdp']],
  ['backup-nas', 'Frankfurt', ['smb', 'ftp']],
  ['auth-server', 'Singapore', ['https', 'ssh']],
  ['internal-web', 'US East', ['http', 'https']],
  ['ops-files', 'London HQ', ['smb', 'ssh']],
  ['qa-workstation', 'Singapore', ['rdp', 'ftp']],
]
async function sample(db: D1Database) {
  const now = Date.now()
  await db.prepare('CREATE TABLE IF NOT EXISTS local_seed (id INTEGER PRIMARY KEY)').run()
  if (!(await db.prepare('SELECT id FROM local_seed').first())) {
    const statements = examples.map(([name, loc, services], i) =>
      db
        .prepare(
          `INSERT INTO canaries
      (id,name,location,services,bind_ip,created_at,enrolled_at,last_seen,version,architecture,applied_revision,running_services)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
        )
        .bind(
          `demo-${i}`,
          name,
          loc,
          JSON.stringify(services.map((type) => ({ type, port: protocols[type][1] }))),
          `10.0.${(i % 3) + 1}.${i + 10}`,
          now - (i + 1) * 86400000,
          now - (i + 1) * 86400000,
          now - (i === 2 ? 1080000 : i === 7 ? 14400000 : 12000),
          '0.1.0',
          'amd64',
          '1',
          services.length,
        ),
    )
    const counts = [1, 2, 1, 3, 6, 2, 1, 2, 4, 3, 8, 4, 2, 3, 1, 2, 5, 3, 9, 6, 3, 2, 4, 5]
    let index = 0
    for (let h = 0; h < 168; h++) {
      const n = h < 24 ? counts[23 - h] : (h * 13) % 9
      for (let j = 0; j < n; j++) {
        const i = index % examples.length
        const kind = examples[i][2].at(index === 0 ? -1 : 0)!
        const at = h === 0 ? now - [2, 8, 23, 34, 47][j] * 60000 : now - (h * 60 + j + 1) * 60000
        statements.push(
          db
            .prepare(
              'INSERT INTO alerts(agent_id,id,protocol,action,source,destination,occurred_at,received_at,acknowledged_at,acknowledged_by) VALUES(?,?,?,?,?,?,?,?,?,?)',
            )
            .bind(
              `demo-${i}`,
              `sample-${index}`,
              kind,
              kind.startsWith('http') ? 'http_request' : 'connection',
              `192.168.${10 + i}.${[42, 87, 15, 103, 24][index % 5]}:51222`,
              `10.0.${(i % 3) + 1}.${i + 10}:${protocols[kind][1]}`,
              at,
              at,
              index < 6 ? null : now,
              null,
            ),
        )
        index++
      }
    }
    await db.batch([...statements, db.prepare('INSERT INTO local_seed VALUES(1)')])
  }
  await db
    .prepare(
      "UPDATE canaries SET last_seen=?-((rowid*7)%28+2)*1000 WHERE id LIKE 'demo-%' AND id NOT IN ('demo-2','demo-7')",
    )
    .bind(now)
    .run()
}
let seeding: Promise<void> | undefined
export default {
  ...worker,
  fetch(req: Request, env: Env & { LAN_HOST?: string }) {
    return respond(async () => {
      const url = new URL(req.url)
      requireValue(['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname), 'Local preview only', 403)
      if (
        url.pathname === '/local/maintain' &&
        req.method === 'POST' &&
        req.headers.get('X-Yellowbird') === '1'
      ) {
        await maintain(env)
        return new Response(null, { status: 204 })
      }
      if (url.pathname === '/api/dashboard') {
        try {
          await (seeding ??= sample(env.DB))
        } finally {
          seeding = undefined
        }
      }
      return route(req, { ...env, AGENT_HOST: env.LAN_HOST || url.host }, true)
    })
  },
}
