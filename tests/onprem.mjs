// Executed inside the isolated container by tests/onprem.sh.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:https'
import { createServer as tcp, connect } from 'node:net'
import { setTimeout as delay } from 'node:timers/promises'
import { TLSSocket, createSecureContext, createServer as tls } from 'node:tls'

const consoleURL = 'https://console.yb.test'
const agentURL = 'https://agents.yb.test'
const credentials =
  'Basic ' + Buffer.from('admin:' + readFileSync('secrets/admin.pass', 'utf8').trim()).toString('base64')
const options = { key: readFileSync('secrets/key.pem'), cert: readFileSync('secrets/cert.pem') }
const proxy = tcp((client) => {
  const service = connect(8443, '127.0.0.1')
  service.on('error', () => client.destroy())
  client.on('error', () => service.destroy())
  client.pipe(service).pipe(client)
})
proxy.listen(443, '127.0.0.1')
await once(proxy, 'listening')
const deliveries = []
const receiver = createServer(options, async (req, res) => {
  let body = ''
  for await (const chunk of req) body += chunk
  deliveries.push(JSON.parse(body))
  res.writeHead(204).end()
})
receiver.listen(443, '127.0.0.2')
await once(receiver, 'listening')

async function start() {
  const proc = spawn('node', ['server.mjs'], { stdio: ['ignore', 'pipe', 'inherit'] })
  const [line] = await once(proc.stdout, 'data', { signal: AbortSignal.timeout(5000) })
  assert.match(line.toString(), /listening/)
  return proc
}
async function stop(proc) {
  proc.kill()
  const [code] = await once(proc, 'exit', { signal: AbortSignal.timeout(5000) })
  assert.equal(code, 0)
}
async function api(path, body, method = body ? 'POST' : 'GET', status = 200) {
  const res = await fetch(consoleURL + '/api/' + path, {
    method,
    body: JSON.stringify(body),
    headers: {
      authorization: credentials,
      origin: consoleURL,
      'X-Yellowbird': '1',
      'Content-Type': 'application/json',
    },
  })
  const data = await res.json()
  assert.equal(res.status, status, data.error)
  return data
}
async function checkMail(port) {
  let accepted = false
  function session(socket) {
    socket.write('220 hello\r\n')
    function listen(stream) {
      stream.on('data', (buf) => {
        const cmd = buf.toString()
        if (cmd.startsWith('EHLO'))
          stream.write(stream.encrypted ? '250 AUTH PLAIN\r\n' : '250 STARTTLS\r\n')
        else if (cmd.startsWith('STARTTLS')) {
          stream.removeAllListeners('data')
          stream.write('220 ready\r\n')
          listen(new TLSSocket(stream, { isServer: true, secureContext: createSecureContext(options) }))
        } else if (cmd.startsWith('AUTH')) {
          assert.equal(stream.encrypted, true)
          stream.write('235 ok\r\n')
        } else if (cmd.startsWith('DATA')) stream.write('354 ready\r\n')
        else if (cmd.startsWith('QUIT')) stream.end()
        else {
          if (cmd.includes('Subject: Yellowbird: test notification')) accepted = true
          stream.write('250 ok\r\n')
        }
      })
    }
    listen(socket)
  }
  const mail = port === 465 ? tls(options, session) : tcp(session)
  mail.listen(port, '127.0.0.3')
  await once(mail, 'listening')
  const { id } = await api('endpoints', {
    name: 'Mail ' + port,
    kind: 'smtp',
    enabled: false,
    actions: [],
    connection: {
      host: 'mail.yb.internal',
      port,
      username: 'test',
      password: 'test',
      from: 'ops@yb.internal',
      to: 'noc@yb.internal',
    },
  })
  await api(`endpoints/${id}/test`, {})
  assert.ok(accepted)
  mail.close()
}
let server = await start()
for (const path of ['/', '/api/dashboard', '/yellowbird.svg']) {
  assert.equal((await fetch(consoleURL + path)).status, 401)
  assert.equal((await fetch(agentURL + path, { headers: { authorization: credentials } })).status, 404)
  assert.equal((await fetch(consoleURL + path, { headers: { authorization: credentials } })).status, 200)
}
assert.equal(
  (await fetch(consoleURL + '/api/canaries', { method: 'POST', headers: { authorization: credentials } }))
    .status,
  403,
)
const initial = await api('dashboard')
assert.equal(initial.local, false)
assert.deepEqual(initial.canaries, [])
const blocked = await api('endpoints', {
  kind: 'webhook',
  name: 'Unapproved',
  enabled: false,
  actions: [],
  connection: { url: 'https://unapproved.yb.internal/events' },
})
const denied = await api(`endpoints/${blocked.id}/test`, {}, 'POST', 502)
assert.match(denied.error, /ALERT_HOSTS/)
const { id: hook } = await api('endpoints', {
  kind: 'webhook',
  name: 'Internal',
  format: 'json',
  enabled: true,
  actions: [],
  connection: { url: 'https://siem.yb.internal/events' },
})
const { id, command } = await api('canaries', {
  name: 'test',
  location: 'lab',
  bind_ip: '127.0.0.1',
  services: [{ type: 'http', port: 18080 }],
})
const script = await (await fetch(agentURL + '/install.sh')).text()
assert.ok(command.includes(createHash('sha256').update(script).digest('hex')))
const arch = process.arch === 'x64' ? 'amd64' : 'arm64'
const hash = script.match(new RegExp(`arch=${arch}; digest='([a-f0-9]{64})'`))[1]
const binary = Buffer.from(await (await fetch(agentURL + '/downloads/' + hash)).arrayBuffer())
assert.equal(createHash('sha256').update(binary).digest('hex'), hash)
writeFileSync('/tmp/agent', binary, { mode: 0o700 })
const enroll = () =>
  fetch(agentURL + '/v1/enroll', {
    method: 'POST',
    headers: { authorization: 'Bearer ' + command.match(/yb_[a-f0-9]{64}/)[0] },
  })
const config = await (await enroll()).json()
assert.equal(config.agent.id, id)
assert.equal((await enroll()).status, 401)
config.agent.data_dir = '/tmp/state'
Object.assign(config.orchestrator, {
  ca_file: '/app/secrets/cert.pem',
  heartbeat_interval: '1s',
  config_poll_interval: '1s',
})
writeFileSync('/tmp/config.json', JSON.stringify(config), { mode: 0o600 })
const agent = spawn('/tmp/agent', ['-config', '/tmp/config.json'], {
  stdio: ['ignore', 'ignore', 'inherit'],
})
const deadline = AbortSignal.timeout(15000)
while (!(await api('dashboard')).canaries[0].running_services)
  await delay(100, undefined, { signal: deadline })
await fetch('http://127.0.0.1:18080/')
while (!deliveries.some((d) => d.action === 'http_request'))
  await delay(100, undefined, { signal: deadline })
assert.equal(deliveries[0].agent_id, id)
await stop(agent)
await stop(server)
server = await start()
const { alerts } = await api('dashboard')
const alert = alerts.find((a) => a.action === 'http_request')
assert.equal(alert.agent_id, id)
await api(`alerts/${id}/${alert.id}`, {})
assert.equal((await api('dashboard')).alerts.find((a) => a.id === alert.id).acknowledged_by, 'admin')
await api(`endpoints/${hook}/test`, {})
assert.equal(deliveries.at(-1).event, 'yellowbird.test')
await checkMail(465)
await checkMail(587)
await stop(server)
console.log('Offline HTTPS, authentication, agent enrollment, alerts, restart, SIEM and SMTP passed.')
process.exit(0)
