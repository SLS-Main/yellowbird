import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { configuration, provision } from '../scripts/cloudflare.mjs'

const account = '1'.repeat(32)
const vars = {
  ADMIN_HOST: 'admin.fleet.test',
  AGENT_HOST: 'agents.fleet.test',
  ACCESS_ISSUER: 'https://org.cloudflareaccess.com',
  ACCESS_AUD: 'a'.repeat(64),
}

test('generated production config isolates administration and rejects unsafe configuration', () => {
  for (const change of [
    { ADMIN_HOST: vars.AGENT_HOST },
    { AGENT_HOST: 'test.workers.dev' },
    { ACCESS_ISSUER: 'https://org.invalid' },
    { ACCESS_AUD: '' },
    { ADMIN_HOST: 'console.example.com' },
    { AGENT_HOST: 'bad/name' },
  ])
    assert.throws(() => configuration(account, { ...vars, ...change }))
  const c = configuration(account, vars)
  assert.equal(c.main, 'worker/index.ts')
  assert.equal(c.assets.run_worker_first, true)
  assert.equal(c.workers_dev, false)
  assert.equal(c.preview_urls, false)
  assert.deepEqual(
    c.routes.map((r) => r.pattern),
    [vars.ADMIN_HOST, vars.AGENT_HOST],
  )
  assert.equal(c.r2_buckets, undefined)
  assert.equal(c.queues.consumers[0].queue, c.queues.producers[0].queue)
})

test('deploy provisions once, migrates before publishing and preserves existing keys and databases', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'yb-deploy-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const c = configuration(account, vars)
  const commands = [],
    queues = new Set(),
    db = [],
    secrets = []
  let saved
  const fake = (args, opts) => {
    assert.deepEqual(args.slice(-2), ['-c', 'wrangler.production.json'])
    const cmd = args.slice(0, 2).join(' ')
    commands.push(cmd)
    if (cmd === 'd1 list') return db
    if (cmd === 'd1 create') db.push({ name: args[2], uuid: '12345678-1234-1234-1234-123456789abc' })
    if (cmd === 'queues info') return queues.has(args[2])
    if (cmd === 'queues create') queues.add(args[2])
    if (cmd === 'secret list') return secrets
    if (cmd === 'secret put') {
      assert.match(opts.input, /^[a-f0-9]{64}$/)
      assert.equal(readFileSync(join(dir, `${c.name}.key`), 'utf8'), opts.input)
      assert.ok(!JSON.stringify(saved).includes(opts.input))
      secrets.push({ name: args[2] })
    }
  }
  for (let i = 0; i < 2; i++) provision(c, (v) => (saved = structuredClone(v)), fake, dir)
  assert.equal(saved.d1_databases[0].database_id, db[0].uuid)
  assert.equal(queues.size, 2)
  assert.deepEqual(
    commands.filter((a) => !a.endsWith(' list') && !a.endsWith(' info')),
    [
      'd1 create',
      'queues create',
      'queues create',
      'd1 migrations',
      'deploy --no-autoconfig',
      'secret put',
      'd1 migrations',
      'deploy --no-autoconfig',
    ],
  )
  db.length = 0
  assert.throws(() => provision(c, () => {}, fake, dir), /Saved D1 ID/)
})
