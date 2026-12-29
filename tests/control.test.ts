import { test } from 'node:test'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { readFileSync } from 'node:fs'
import {
  configuration,
  validateDraft,
  status,
  validateICMP,
  defaultICMP,
  type Canary,
  type Service,
} from '../worker/model.ts'
import { respond, route } from '../worker/index.ts'
import { agents, alertContext, scanContext, type Env } from '../worker/api.ts'
import actions from '../internal/events/actions.json' with { type: 'json' }
import { bundled, command, digest, installScript, release } from '../worker/installer.ts'
import { createHash } from 'node:crypto'

test('service allowlist and valid wire configuration', () => {
  const raw = {
    name: ' web ',
    location: 'HQ',
    bind_ip: '127.0.0.1',
    services: [{ type: 'ssh' as const, port: 2222 }],
  }
  const draft = validateDraft(raw)
  assert.deepEqual(configuration({ ...draft, revision: 3 } as Canary).services[0], {
    id: 'ssh',
    type: 'ssh',
    listen: '127.0.0.1:2222',
    banner: undefined,
    metadata: { location: 'HQ' },
  })
  assert.throws(() => validateDraft({ ...raw, bind_ip: '127.0.0.256' }))
  assert.throws(() => validateDraft({ ...raw, services: [...raw.services, { type: 'ftp', port: 2222 }] }))
  assert.throws(() => validateDraft({ ...raw, services: [{ type: 'http', port: 80, banner: 'a\nb' }] }))
  assert.equal(status({ enrolled_at: null } as Canary, Date.now()), 'Pending')
})

test('advanced settings validate virtual paths and assign a hostname only to compatible services', () => {
  const base = { name: 'Reports', location: 'HQ', hostname: 'nas.example.test', bind_ip: '127.0.0.1' }
  const file = { path: 'Sales/April.csv', content: 'name,total\nBlue,12\n', modified: '2025-04-30' }
  const services: Service[] = [
    { type: 'ftp', port: 21, files: [file] },
    { type: 'smb', port: 445, files: [file], share: 'Reports' },
    {
      type: 'https',
      port: 443,
      hostname: 'web.example.test',
      page: { status: 503, message: 'Unavailable' },
    },
    { type: 'mysql', port: 3306, server_version: '8.0.33' },
  ]
  const draft = validateDraft({ ...base, services })
  const wire = configuration({ ...draft, revision: 2 } as Canary).services
  assert.deepEqual(
    wire.map((s) => s.hostname),
    [base.hostname, base.hostname, 'web.example.test', undefined],
  )
  assert.deepEqual(wire[0].files, [file])
  assert.equal(wire[1].share, 'Reports')
  assert.equal(wire[2].page?.status, 503)
  assert.equal(wire[3].server_version, '8.0.33')
  for (const invalid of [
    { files: [file, { ...file, path: 'sales/april.csv' }] },
    { files: [file, { ...file, path: 'Sales' }] },
    { files: [{ ...file, path: '../notes' }] },
    { files: [{ ...file, modified: '2025-02-29' }] },
    { files: [{ ...file, content: 'é'.repeat(2049) }] },
    { files: Array(17).fill(file) },
    { hostname: 'bad host' },
    { server_version: '8.0.2' },
    { page: { message: 'incorrect protocol' } },
  ])
    assert.throws(() => validateDraft({ ...base, services: [{ ...services[0], ...invalid }] }))
  assert.throws(() => validateDraft({ ...base, services, hostname: 'a\r\nb' }))
})

const scanMeta = {
  scan_duration_ms: '120',
  scan_connected: '1',
  scan_ports: '22,445',
  scan_services: 'ssh,smb',
}
test('ICMP policy is optional, bounded, and canonicalizes trusted addresses', () => {
  assert.deepEqual(validateICMP(), defaultICMP)
  const icmp = validateICMP({
    ...defaultICMP,
    threshold: 5,
    trusted_ips: ['2001:db8::1', '2001:DB8:0::1', '192.0.2.1'],
  })
  assert.deepEqual(icmp.trusted_ips, ['2001:db8::1', '192.0.2.1'])
  const c = { services: [], revision: 1 } as unknown as Canary
  assert.equal(configuration({ ...c, icmp: defaultICMP }).icmp, undefined)
  assert.deepEqual(configuration({ ...c, icmp }).icmp, icmp)
  for (const change of [
    { threshold: 1 },
    { threshold: 1001 },
    { window_seconds: 61 },
    { window_seconds: 1 },
    { trusted_ips: ['not an ip'] },
    { trusted_ips: ['192.0.2.0/24'] },
    { trusted_ips: Array(65).fill('::1') },
  ]) {
    assert.throws(() => validateICMP({ ...defaultICMP, ...change }))
  }
  assert.equal(scanContext({ ...scanMeta, ping_before_scan_ms: '500' }).ping_before_scan_ms, 500)
  assert.throws(() => scanContext({ ...scanMeta, ping_before_scan_ms: '60001' }))
})
test('scan summaries retain only bounded TCP targets and counts', () => {
  assert.deepEqual(scanContext({ ...scanMeta, payload: 'discard' }), {
    targets: [
      { port: 22, protocol: 'ssh' },
      { port: 445, protocol: 'smb' },
    ],
    duration_ms: 120,
    connected: 1,
  })
  for (const change of [
    { scan_ports: '22,22' },
    { scan_ports: '0,22' },
    { scan_ports: '22,65536' },
    { scan_services: 'ssh' },
    { scan_services: 'ssh,custom' },
    { scan_duration_ms: '10001' },
    { scan_connected: '3' },
  ]) {
    assert.throws(() => scanContext({ ...scanMeta, ...change }))
  }
  assert.throws(() =>
    validateDraft({
      name: 'test',
      location: 'Lab',
      bind_ip: '127.0.0.1',
      services: [{ type: 'tcp', port: 9999 }],
    } as unknown as Canary),
  )
})

test('managed events accept every registered action and reject unrelated protocols', async () => {
  const batches: unknown[][] = []
  const env = {
    DB: { prepare: () => ({ bind: () => ({ first: async () => ({ services: '[]' }) }) }) },
    EVENTS: { sendBatch: async (items: unknown[]) => batches.push(items) },
  } as unknown as Env
  const post = async (events: unknown[]) =>
    respond(() =>
      agents(
        new Request('https://agents.example.org/v1/agents/lab/events', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: 'Bearer agent_' + '1'.repeat(64) },
          body: JSON.stringify(events),
        }),
        env,
      ),
    )
  const base = {
    agent_id: 'lab',
    occurred_at: new Date().toISOString(),
    remote_addr: '192.0.2.24:1234',
    local_addr: '192.0.2.1:21',
  }
  const items = Object.entries(actions).flatMap(([action, definition]) =>
    definition.protocols.map((service) => ({
      ...base,
      id: `${service}-${action}`,
      action,
      service,
      metadata: action === 'port_scan' ? scanMeta : undefined,
      ...(service === 'icmp'
        ? {
            remote_addr: '2001:db8::1',
            local_addr: '2001:db8::2',
            ...(action === 'icmp_unusual' ? { remote_addr: '192.0.2.1', local_addr: '192.0.2.2' } : {}),
            metadata: {
              icmp_type: action === 'icmp_unusual' ? '17' : '128',
              icmp_count: '3',
              icmp_duration_ms: '1000',
              payload: 'discard',
            },
          }
        : {}),
    })),
  )
  assert.equal((await post(items)).status, 202)
  assert.equal(batches[0].length, items.length)
  const first = batches[0].find(
    (item) => (item as { body: { action: string } }).body.action === 'ping',
  ) as { body: { icmp: unknown } }
  assert.deepEqual(first.body.icmp, { type: 128, count: 3, duration_ms: 1000 })
  const ping = {
    ...base,
    id: 'icmp',
    action: 'ping',
    service: 'icmp',
    remote_addr: '192.0.2.1',
    local_addr: '192.0.2.2',
    metadata: { icmp_type: '8', icmp_count: '1', icmp_duration_ms: '0' },
  }
  for (const change of [
    { icmp_type: '0' },
    { icmp_type: '128' },
    { icmp_type: '13' },
    { icmp_count: '-1' },
    { icmp_count: '0' },
    { icmp_duration_ms: '60001' },
  ]) {
    assert.equal((await post([{ ...ping, metadata: { ...ping.metadata, ...change } }])).status, 400)
  }
  for (const change of [
    { action: 'network_discovery' },
    { remote_addr: 'host' },
    { action: 'icmp_probe' },
    { local_addr: '::1' },
  ]) {
    assert.equal((await post([{ ...ping, ...change }])).status, 400)
  }
  for (const action of ['port_scan', 'file_download', 'unknown', 'constructor']) {
    assert.equal((await post([{ ...base, id: 'wrong', action, service: 'ssh' }])).status, 400)
  }
  assert.equal(batches.length, 1)
})

test('alert context includes configured names and omits unknown paths, payloads and arbitrary labels', () => {
  const c = {
    hostname: 'nas',
    services: [
      { type: 'smb', port: 445, share: 'Records', files: [{ path: 'Ops/May.csv', content: 'test' }] },
      { type: 'https', port: 443, hostname: 'web' },
    ],
  } as Canary
  const metadata = {
    decoy_path: '/ops/MAY.csv',
    file_size: '4',
    decoy_hostname: 'nas',
    decoy_share: 'Records',
    payload: 'ignore',
  }
  assert.deepEqual(alertContext(c, 'smb', 'file_download', metadata), {
    decoy_path: '/Ops/May.csv',
    file_size: 4,
    decoy_hostname: 'nas',
    share_name: 'Records',
    http_method: null,
    http_status: null,
  })
  assert.equal(alertContext(c, 'smb', 'file_read', { decoy_path: '/Ops' }).decoy_path, null)
  assert.equal(alertContext(c, 'smb', 'directory_list', metadata).decoy_path, null)
  assert.equal(alertContext(c, 'smb', 'write_denied', { decoy_path: '/Ops/other.csv' }).decoy_path, null)
  assert.equal(alertContext(c, 'smb', 'directory_open', { decoy_path: '/ops' }).decoy_path, '/Ops')
  assert.deepEqual(
    alertContext(c, 'https', 'http_request', {
      method: 'POST',
      status: '403',
      decoy_hostname: 'web',
      path: '/secret',
    }),
    {
      decoy_path: null,
      file_size: null,
      decoy_hostname: 'web',
      share_name: null,
      http_method: 'POST',
      http_status: 403,
    },
  )
  assert.equal(alertContext(c, 'https', 'http_request', { method: 'UNRECOGNIZED' }).http_method, null)
})

test('agent route serves only the two pinned Worker assets', { skip: !bundled }, async () => {
  const env = {
    AGENT_HOST: 'agents.fleet.test',
    ADMIN_HOST: 'console.fleet.test',
    ASSETS: {
      fetch: (url: string) => new Response(readFileSync('dist/dashboard' + new URL(url).pathname)),
    },
  } as unknown as Env
  for (const hash of Object.values(release!)) {
    const res = await route(new Request(`https://agents.fleet.test/downloads/${hash}`), env)
    assert.equal(
      createHash('sha256')
        .update(new Uint8Array(await res.arrayBuffer()))
        .digest('hex'),
      hash,
    )
  }
  const missing = await respond(() =>
    route(new Request('https://agents.fleet.test/downloads/index.html'), env),
  )
  assert.equal(missing.status, 404)
})

test('production admin assets and API require Access, and the agent host cannot serve them', async () => {
  const env = {
    ADMIN_HOST: 'admin.example.org',
    AGENT_HOST: 'agents.example.org',
    ACCESS_AUD: 'aud',
    ACCESS_ISSUER: 'https://team.cloudflareaccess.com',
  } as Env
  for (const [url, code] of [
    ['https://admin.example.org/', 403],
    ['https://admin.example.org/api/dashboard', 403],
    ['https://admin.example.org/api/endpoints', 403],
    ['https://agents.example.org/api/endpoints', 404],
    ['https://admin.example.org/assets/public.js', 403],
    ['https://other.example.org/', 404],
    ['https://agents.example.org/api/dashboard', 404],
    ['https://agents.example.org/', 404],
    ['https://agents.example.org/v1/agents/test/events', 401],
    ['http://agents.example.org/install.sh', 404],
  ] as const) {
    const res = await respond(() =>
      route(
        new Request(url, { headers: { 'Cf-Access-Authenticated-User-Email': 'test@example.org' } }),
        env,
      ),
    )
    assert.equal(res.status, code, url)
  }
  const forged = new Request('https://admin.example.org/', {
    headers: { 'Cf-Access-Jwt-Assertion': 'invalid' },
  })
  assert.equal((await respond(() => route(forged, env))).status, 403)
})

function database() {
  const db = new DatabaseSync(':memory:')
  db.exec(readFileSync('migrations/0001_control.sql', 'utf8'))
  db.exec(readFileSync('migrations/0002_decoy_path.sql', 'utf8'))
  db.exec(readFileSync('migrations/0003_alert_context.sql', 'utf8'))
  db.exec(readFileSync('migrations/0004_scan_detection.sql', 'utf8'))
  db.exec(readFileSync('migrations/0005_icmp.sql', 'utf8'))
  db.exec(readFileSync('migrations/0006_alert_endpoints.sql', 'utf8'))
  db.exec(readFileSync('migrations/0007_alert_templates.sql', 'utf8'))
  return db
}

test('discovery groups out-of-order echo summaries across canaries, once per window', () => {
  const db = database()
  db.exec(
    `INSERT INTO alert_endpoints(id,name,kind,enabled,actions,sealed) VALUES('ops','ops','smtp',1,'["network_discovery"]','sealed')`,
  )
  for (const id of ['a', 'b', 'c'])
    db.prepare(
      `INSERT INTO canaries(id,name,location,services,bind_ip,created_at) VALUES(?,?,'','[]','127.0.0.1',100)`,
    ).run(id, id)
  const echo = (agent: string, at: number, source = '192.0.2.12', action = 'ping') =>
    db
      .prepare(
        `INSERT OR IGNORE INTO alerts(agent_id,id,protocol,action,source,destination,occurred_at,received_at,icmp) VALUES(?,?,'icmp',?,?,'192.0.2.1',?,1000000,?)`,
      )
      .run(agent, String(at), action, source, at, JSON.stringify({ type: 8, count: 2, duration_ms: 10 }))
  const groups = () => db.prepare(`SELECT icmp FROM alerts WHERE action='network_discovery'`).all()
  echo('a', 100000)
  echo('b', 100001, '192.0.2.15')
  echo('c', 100002, undefined, 'icmp_unusual')
  echo('a', 100003)
  echo('c', 5000)
  assert.equal(groups().length, 0)
  echo('b', 99000, undefined, 'icmp_probe')
  echo('c', 105000)
  echo('c', 105000)
  assert.equal(groups().length, 1)
  assert.equal(db.prepare('SELECT count(*) AS n FROM alert_deliveries').get()?.n, 1)
  assert.deepEqual(JSON.parse(String(groups()[0].icmp)), {
    agents: ['a', 'b', 'c'],
    type: 8,
    count: 6,
    duration_ms: 6000,
  })
  echo('b', 200000)
  echo('a', 260000)
  assert.equal(groups().length, 2)
  db.close()
})

test('offline transitions emit exactly one alert per outage', () => {
  const db = database()
  db.exec(
    `INSERT INTO canaries(id,name,location,services,bind_ip,created_at) VALUES('one','one','','[]','127.0.0.1',100)`,
  )
  const count = () => db.prepare('SELECT count(*) n FROM alerts').get()?.n
  db.exec('UPDATE canaries SET offline_since=200; UPDATE canaries SET offline_since=300')
  assert.equal(count(), 1)
  db.exec('UPDATE canaries SET offline_since=NULL; UPDATE canaries SET offline_since=400')
  assert.equal(count(), 2)
  db.exec('DELETE FROM canaries')
  assert.equal(count(), 0)
  db.close()
})

test('command pins the installer and passes token outside argv', async () => {
  const origin = 'https://agents.example.org'
  const script = installScript(origin)
  const token = 'yb_' + 'a'.repeat(64)
  const cmd = await command(origin, 'demo-1', token)
  assert.ok(cmd.includes(await digest(script)))
  assert.ok(cmd.includes(`<<<'${token}'`))
  assert.ok(!script.includes(token))
  const upgrade = await command(origin, 'demo-1')
  assert.ok(upgrade.includes(await digest(script)))
  assert.ok(upgrade.includes(`bash "$file" 'demo-1' </dev/null`))
  assert.ok(!upgrade.includes('yb_'))
  await assert.rejects(command(origin, "host'; echo oops"))
  for (const input of [cmd, upgrade, script]) execFileSync('bash', ['-n'], { input })
  assert.ok(script.includes('User=canary') && !/@[A-Z0-9]+@/.test(script))
})

test('GitHub mode only redirects the public binary download', () => {
  const origin = 'https://agents.example.org'
  const script = installScript(origin, 'agent-v1.2.3')
  execFileSync('bash', ['-n'], { input: script })
  assert.ok(
    script.includes(
      'https://github.com/SLS-Main/yellowbird/releases/download/agent-v1.2.3/canary-linux-$arch',
    ),
  )
  assert.ok(script.includes('sha256sum -c -'))
  assert.ok(script.includes(`origin='${origin}'`))
  assert.ok(script.includes('-H @- "$origin/v1/enroll"'))
  assert.ok(!script.includes('$origin/downloads'))
  assert.throws(() => installScript(origin, 'latest'))
  assert.ok(installScript(origin, '').includes('$origin/downloads/$digest'))
})
