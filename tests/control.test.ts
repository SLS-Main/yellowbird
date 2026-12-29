import { test } from 'node:test'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { readFileSync } from 'node:fs'
import { configuration, validateDraft, status, type Canary, type Service } from '../worker/model.ts'
import { respond, route } from '../worker/index.ts'
import type { Env } from '../worker/api.ts'
import { command, digest, installScript } from '../worker/installer.ts'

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

test('offline transitions emit exactly one alert per outage', () => {
  const db = new DatabaseSync(':memory:')
  db.exec(readFileSync('migrations/0001_control.sql', 'utf8'))
  db.exec(readFileSync('migrations/0002_decoy_path.sql', 'utf8'))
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
  const cmd = await command(origin, 'yb_test')
  assert.ok(cmd.includes(await digest(script)))
  assert.ok(cmd.includes(`<<<'yb_test'`))
  assert.ok(!script.includes('yb_test'))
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
