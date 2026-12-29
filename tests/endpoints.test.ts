import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync, type SQLInputValue } from 'node:sqlite'
import { readFileSync, readdirSync } from 'node:fs'
import { admin, consume, type Env, type EventMessage } from '../worker/api.ts'
import { dispatch, endpoints } from '../worker/endpoints.ts'
import { destination, deliver, httpPayload, notice } from '../worker/delivery.ts'
import { message, example, presentation, bodyText, subjectText } from '../worker/templates.ts'
import { sendMail, type MailSettings } from '../worker/smtp.ts'
import { respond } from '../worker/index.ts'
import type { Alert } from '../worker/model.ts'

function setup() {
  const sql = new DatabaseSync(':memory:')
  for (const file of readdirSync('migrations')
    .filter((file) => file.endsWith('.sql'))
    .sort())
    sql.exec(readFileSync('migrations/' + file, 'utf8'))
  sql.exec(
    `INSERT INTO canaries(id,name,location,services,bind_ip,created_at) VALUES('a','web','HQ','[]','127.0.0.1',1)`,
  )
  const DB = {
    prepare(query: string) {
      const stmt = sql.prepare(query)
      let values: SQLInputValue[] = []
      return {
        bind(...input: SQLInputValue[]) {
          values = input
          return this
        },
        async first() {
          return stmt.get(...values)
        },
        async all() {
          return { results: stmt.all(...values) }
        },
        async run() {
          return { meta: stmt.run(...values) }
        },
      }
    },
    batch(stmts: D1PreparedStatement[]) {
      return Promise.all(stmts.map((stmt) => stmt.all()))
    },
  }
  const env = { DB, ALERT_KEY: '1'.repeat(64) } as unknown as Env
  const origin = 'https://console.example.org'
  function call(method: string, path: string, data?: unknown) {
    return respond(() =>
      admin(
        new Request(origin + '/api/endpoints' + path, {
          method,
          headers: { origin, 'X-Yellowbird': '1', 'Content-Type': 'application/json' },
          body: JSON.stringify(data),
        }),
        env,
        'ops@example.org',
      ),
    )
  }
  return { sql, env, call }
}

const settings = { name: 'Ops', kind: 'webhook', actions: ['offline'], enabled: true }
const connection = { url: 'https://alerts.example.org/hook-secret', bearer: 'private-token' }
test('templates wrap existing messages, preserve literal values and validate variables', () => {
  const n = example('port_scan')
  n.location = 'HQ {{source}}'
  n.alert!.scan!.ping_before_scan_ms = 0
  const p = presentation('smtp', {
    format: 'text',
    template: 'Investigate:\n{{message}}\nPing: {{ ping_before_scan_ms }} ms {{decoy_path}}',
    subject: '[{{priority}}] {{canary}} · {{location}}',
  })
  assert.equal(bodyText(n, p), `Investigate:\n${message(n)}\nPing: 0 ms `)
  assert.equal(subjectText(n, p), '[high] files-01 · HQ {{source}}')
  for (const template of [
    '',
    '  ',
    '{{token}}',
    '{{constructor}}',
    '{{source',
    '{{alert.id}}',
    'a'.repeat(2049),
  ])
    assert.throws(() => presentation('webhook', { format: 'text', template }))
  assert.throws(() => presentation('smtp', { ...p, subject: 'Test\nCc: x' }))
  assert.throws(() => presentation('slack', { format: 'json' }))
  const custom = presentation('slack', {
    format: 'text',
    template: 'Attention: {{protocol}} {{summary}} from {{source}}',
  })
  for (const kind of ['slack', 'discord', 'teams', 'pagerduty'] as const) {
    const payload = httpPayload(
      kind === 'pagerduty' ? { kind, key: 'key' } : { kind, url: '', bearer: '' },
      [n],
      custom,
    )
    assert.match(JSON.stringify(payload), /Attention: TCP reconnaissance detected from 192.0.2.10/)
  }
})

test('saved formats deliver plain text and one structured JSON alert per event with credentials unchanged', async (t) => {
  const { sql, env, call } = setup()
  t.after(() => sql.close())
  const received: { body: string; headers: Headers }[] = []
  t.mock.method(globalThis, 'fetch', async (_: string, init: RequestInit) => {
    received.push({ body: String(init.body), headers: new Headers(init.headers) })
    return new Response(null, { status: 204 })
  })
  const draft = { ...settings, actions: [], format: 'text', template: 'On {{canary}}: {{summary}}' }
  const res = await call('POST', '', { ...draft, connection })
  const { id } = (await res.json()) as { id: string }
  const path = '/' + id
  sql.exec('UPDATE canaries SET offline_since=2')
  await dispatch(env)
  assert.equal(received[0].body, 'On web: canary offline')
  assert.equal(received[0].headers.get('Content-Type'), 'text/plain; charset=utf-8')
  assert.equal((await call('PUT', path, { ...draft, revision: 1, template: '{{typo}}' })).status, 400)
  const template = 'Review "{{decoy_path}}"\nSize: {{file_size}}'
  sql.exec(`INSERT INTO alerts(agent_id,id,protocol,action,source,destination,occurred_at,received_at,decoy_path,file_size)
    VALUES('a','event1','smb','file_download','192.0.2.10','192.0.2.20',5,6,'/a.csv',0)`)
  assert.equal((await call('PUT', path, { ...draft, revision: 1, format: 'json', template })).status, 200)
  assert.equal((await endpoints(env.DB))[0].template, template)
  await dispatch(env)
  const { headers, body } = received[1]
  assert.equal(headers.get('Content-Type'), 'application/json')
  assert.equal(headers.get('Authorization'), 'Bearer private-token')
  const data = JSON.parse(body)
  assert.equal(data.id, 'event1')
  assert.equal(data.delivery_id, headers.get('Idempotency-Key'))
  assert.equal(data.agent_id, 'a')
  assert.equal(data.action, 'file_download')
  assert.equal(data.event, 'yellowbird.alert')
  assert.equal(data.file_size, 0)
  assert.equal(data.message, 'Review "/a.csv"\nSize: 0')
  assert.doesNotMatch(body, /acknowledged|private-token|sealed|endpoint_id|lease/)
  assert.equal((await call('POST', path + '/test')).status, 200)
  assert.equal(JSON.parse(received[2].body).event, 'yellowbird.test')
  assert.equal(JSON.parse(received[2].body).action, 'file_download')
  assert.equal(
    (await call('PUT', path, { ...draft, format: 'json', template: '', revision: 2 })).status,
    200,
  )
  sql.exec('UPDATE canaries SET offline_since=NULL; UPDATE canaries SET offline_since=3')
  await dispatch(env)
  assert.equal(JSON.parse(received[3].body).message, undefined)
})

test('managed deliveries are sealed, filtered, deduplicated, leased and retried with a stable id', async (t) => {
  const { sql, env, call } = setup()
  t.after(() => sql.close())
  const received: { url: string; init: RequestInit; body: Record<string, unknown> }[] = []
  let status = 503
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    received.push({ url, init, body: JSON.parse(String(init.body)) })
    return new Response('sensitive server response', { status })
  })
  const created = await call('POST', '', { ...settings, connection })
  const { id } = (await created.json()) as { id: string }
  assert.ok(id)
  const path = '/' + id
  const original = sql.prepare('SELECT sealed FROM alert_endpoints').get()?.sealed
  assert.doesNotMatch(String(original), /hook-secret|private-token/)
  const snapshot = await admin(new Request('https://console.example.org/api/dashboard'), env, 'admin')
  assert.doesNotMatch(await snapshot.text(), /hook-secret|private-token|sealed/)
  assert.equal((await call('PUT', path, { ...settings, revision: 1 })).status, 200)
  assert.equal((await call('PUT', path, { ...settings, revision: 1 })).status, 409)
  assert.equal(sql.prepare('SELECT sealed FROM alert_endpoints').get()?.sealed, original)
  sql.exec(`INSERT INTO alerts(agent_id,id,protocol,action,source,destination,occurred_at,received_at)
    VALUES('a','one','ftp','file_open','192.0.2.2','',1,1);
    UPDATE canaries SET offline_since=2;
    INSERT OR IGNORE INTO alerts SELECT * FROM alerts;`)
  const get = async () => (await endpoints(env.DB))[0]
  assert.equal((await get()).pending, 1)
  await Promise.all([dispatch(env), dispatch(env)])
  assert.equal(received.length, 1)
  const first = received[0]
  assert.equal(first.url, connection.url)
  assert.equal(first.init.redirect, 'manual')
  assert.equal(new Headers(first.init.headers).get('Authorization'), 'Bearer private-token')
  assert.equal(first.body.summary, 'canary offline')
  assert.equal(first.body.event, 'yellowbird.alert')
  assert.equal(first.body.canary, 'web')
  assert.doesNotMatch(JSON.stringify(first.body), /acknowledged|sealed|private-token|endpoint_id|lease/)
  assert.equal((await get()).last_error, 'Delivery rejected (HTTP 503)')
  await dispatch(env)
  assert.equal(received.length, 1)
  status = 200
  sql.exec('UPDATE alert_deliveries SET due=1')
  await dispatch(env)
  assert.equal(received.length, 2)
  assert.equal(new Headers(received[1].init.headers).get('Idempotency-Key'), first.body.id)
  assert.equal((await get()).pending, 0)
  assert.ok((await get()).last_sent)
  assert.equal((await get()).last_error, null)
  assert.equal((await call('POST', path + '/test')).status, 200)
  assert.equal(received[2].body.event, 'yellowbird.test')
  assert.equal((await call('POST', path + '/test')).status, 429)
  assert.equal((await call('PUT', path, { ...settings, enabled: false, revision: 2 })).status, 200)
  sql.exec('UPDATE canaries SET offline_since=NULL; UPDATE canaries SET offline_since=3')
  assert.equal((await get()).pending, 0)
  assert.equal((await call('DELETE', path)).status, 200)
  assert.equal((await endpoints(env.DB)).length, 0)
})

test('bursts continue in bounded batches and a failing provider does not block another', async (t) => {
  const { sql, env, call } = setup()
  t.after(() => sql.close())
  const more: EventMessage[] = []
  env.EVENTS = {
    send: async (body: EventMessage) => {
      more.push(body)
    },
  } as unknown as Queue<EventMessage>
  const ids: string[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    if (url === connection.url) {
      ids.push(JSON.parse(String(init.body)).id)
      return new Response(null, { status: 204 })
    }
    return new Response(null, { status: 429 })
  })
  await call('POST', '', { ...settings, actions: [], connection })
  await call('POST', '', {
    ...settings,
    name: 'Chat',
    kind: 'slack',
    actions: [],
    connection: { url: 'https://hooks.slack.com/services/a/b/c' },
  })
  const invoke = (items: EventMessage[]) =>
    consume({ messages: items.map((body) => ({ body })) } as unknown as MessageBatch<EventMessage>, env)
  const items = Array.from(
    { length: 10 },
    (_, i) =>
      ({
        agent_id: 'a',
        id: `evt-${i}`,
        protocol: 'ssh',
        action: 'connection',
        source: '192.0.2.1',
        destination: '',
        occurred_at: 1,
        received_at: 1,
        acknowledged_at: null,
        acknowledged_by: null,
      }) as Alert,
  )
  await invoke([...items, ...items])
  assert.deepEqual(more, [{ dispatch: true }])
  await invoke(more)
  assert.deepEqual(
    ids,
    items.map((item) => `a:${item.id}`),
  )
  const [chat, ops] = await endpoints(env.DB)
  assert.equal(chat.pending, 10)
  assert.match(chat.last_error!, /429/)
  assert.equal(ops.pending, 0)
  assert.ok(ops.last_sent)
})

test('missing key, host permissions, repeated failures and changing receivers fail safely', async (t) => {
  const { sql, env, call } = setup()
  t.after(() => sql.close())
  const network = t.mock.method(globalThis, 'fetch', async () => {
    throw Error('unexpected network')
  })
  env.ALERT_KEY = undefined
  assert.equal((await call('POST', '', { ...settings, connection })).status, 503)
  env.ALERT_KEY = '2'.repeat(64)
  const { id } = (await (await call('POST', '', { ...settings, connection })).json()) as { id: string }
  env.LOCAL_PREVIEW = '1'
  sql.exec('UPDATE canaries SET offline_since=1')
  for (let i = 0; i < 6; i++) {
    sql.exec('UPDATE alert_deliveries SET due=0')
    await dispatch(env)
  }
  const [state] = await endpoints(env.DB)
  assert.equal(state.failed, 1)
  assert.match(state.last_error!, /ALERT_HOSTS/)
  assert.equal(sql.prepare('SELECT attempts FROM alert_deliveries').get()?.attempts, 5)
  env.ALERT_HOSTS = 'alerts.example.org'
  env.ALERT_KEY = '3'.repeat(64)
  const res = await call('POST', `/${id}/test`)
  assert.equal(res.status, 502)
  assert.match(await res.text(), /Cannot read connection/)
  assert.equal(network.mock.callCount(), 0)
  assert.equal((await call('PUT', '/' + id, { ...settings, revision: 1, connection })).status, 200)
  assert.equal((await endpoints(env.DB))[0].failed, 0)
})

const mail: MailSettings = {
  host: 'smtp.example.org',
  port: 465,
  username: 'user',
  password: 'a password',
  from: 'yb@example.org',
  to: ['ops@example.org', 'help@example.org'],
}
test('destination validation prevents plaintext, header injection and wrong provider hosts', () => {
  for (const url of [
    'http://example.org/',
    'https://foo:password@example.org',
    'https://localhost',
    'https://[::1]',
    'https://127.1/',
    'https://service.internal',
    'https://example.org:8080',
  ])
    assert.throws(() => destination('webhook', { url }))
  assert.throws(() => destination('slack', { url: 'https://hooks.slack.com.example.org/services/test' }))
  assert.throws(() => destination('webhook', { ...connection, bearer: 'a\r\nX: header' }))
  assert.throws(() => destination('pagerduty', { key: 'short' }))
  const valid = { ...mail, to: mail.to.join(', ') }
  assert.deepEqual(destination('smtp', valid), { kind: 'smtp', mail })
  for (const patch of [
    { port: 25 },
    { password: '' },
    { from: 'user@example.org\r\nBcc: a@a.io' },
    { to: 'bad' },
  ])
    assert.throws(() => destination('smtp', { ...valid, ...patch }))
})

test('provider payloads preserve context, prevent Discord mentions and prioritize scans', async () => {
  const n = notice(
    {
      id: 'one',
      agent_id: 'lab',
      action: 'port_scan',
      source: '192.0.2.1',
      destination: '192.0.2.2',
      protocol: 'tcp',
      occurred_at: 1,
      scan: {
        targets: [{ protocol: 'ssh', port: 2222 }],
        duration_ms: 42,
        connected: 1,
        ping_before_scan_ms: 500,
      },
    } as Alert,
    'web',
    'London',
    [],
  )
  assert.match(message(n), /ssh:2222/)
  assert.match(message(n), /Ping 500 ms/)
  const slack = httpPayload({ kind: 'slack', url: '', bearer: '' }, [n])
  assert.match(JSON.stringify(slack), /reconnaissance detected/)
  assert.match(JSON.stringify(httpPayload({ kind: 'teams', url: '', bearer: '' }, [n])), /AdaptiveCard/)
  const discord = httpPayload({ kind: 'discord', url: '', bearer: '' }, Array(16).fill(n))
  assert.deepEqual(discord.allowed_mentions, { parse: [] })
  assert.ok(discord.content!.length <= 2000)
  const pd = httpPayload({ kind: 'pagerduty', key: 'a'.repeat(32) }, [n])
  assert.equal(pd.payload?.severity, 'critical')
  assert.equal(pd.dedup_key, n.id)
  await assert.rejects(deliver({ kind: 'pagerduty', key: '' }, [n], { LOCAL_PREVIEW: '1' }), /ALERT_HOSTS/)
})

function smtpTransport(upgrade: boolean, advertise = true) {
  const transcript: string[] = []
  function socket(tls: boolean, greeting: boolean): Socket {
    let server: ReadableStreamDefaultController
    const send = (line: string) => server.enqueue(new TextEncoder().encode(line + '\r\n'))
    const readable = new ReadableStream({
      start(controller) {
        server = controller
        if (greeting) send('220 hello')
      },
    })
    const writable = new WritableStream({
      write(bytes) {
        const line = new TextDecoder().decode(bytes).trim()
        transcript.push(line)
        if (line.startsWith('EHLO'))
          send(
            tls
              ? `250-ok\r\n250 AUTH ${upgrade ? 'LOGIN' : 'PLAIN'}`
              : advertise
                ? '250 STARTTLS'
                : '250 AUTH LOGIN',
          )
        else if (line === 'STARTTLS') send('220 proceed')
        else if (line === 'AUTH LOGIN' || line === btoa(mail.username)) send('334 challenge')
        else if (line.startsWith('AUTH PLAIN') || line === btoa(mail.password)) send('235 authenticated')
        else if (line === 'DATA') send('354 continue')
        else send('250 ok')
      },
    })
    return {
      opened: Promise.resolve({}),
      readable,
      writable,
      startTls() {
        transcript.push('TLS')
        return socket(true, false)
      },
      close: async () => {},
    } as unknown as Socket
  }
  return {
    transcript,
    dial: (_: SocketAddress, opts: SocketOptions) => {
      assert.equal(opts.secureTransport, upgrade ? 'starttls' : 'on')
      return socket(!upgrade, true)
    },
  }
}
test('SMTP authenticates only after mandatory TLS, addresses all recipients and encodes the body', async () => {
  for (const port of [465, 587] as const) {
    const { transcript, dial } = smtpTransport(port === 587)
    await sendMail({ ...mail, port }, 'Alert', 'Test ✓', dial)
    if (port === 587)
      assert.deepEqual(transcript.slice(0, 7), [
        'EHLO yellowbird.local',
        'STARTTLS',
        'TLS',
        'EHLO yellowbird.local',
        'AUTH LOGIN',
        btoa(mail.username),
        btoa(mail.password),
      ])
    else assert.ok(transcript.includes('AUTH PLAIN ' + btoa('\0user\0a password')))
    assert.ok(transcript.includes('RCPT TO:<help@example.org>'))
    assert.ok(transcript.some((line) => line.endsWith(Buffer.from('Test ✓').toString('base64') + '\r\n.')))
    assert.equal(transcript.at(-1), 'QUIT')
  }
  const { dial, transcript } = smtpTransport(true, false)
  await assert.rejects(sendMail({ ...mail, port: 587 }, 'Alert', 'Body', dial), /requires STARTTLS/)
  assert.deepEqual(transcript, ['EHLO yellowbird.local'])
})
