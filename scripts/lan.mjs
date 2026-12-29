// Wrangler has privileged developer endpoints. Only forward Yellowbird routes
// through this TLS listener, leaving Wrangler itself bound to loopback.
import { execFileSync } from 'node:child_process'
import { randomBytes, timingSafeEqual, X509Certificate } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import { createServer } from 'node:https'
import { BlockList } from 'node:net'
import { networkInterfaces } from 'node:os'
import { unstable_dev } from 'wrangler'

const ip = process.argv[2]
const nic = Object.values(networkInterfaces())
  .flat()
  .find((n) => n.family === 'IPv4' && n.address === ip)
if (!nic?.cidr || nic.internal || !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) {
  throw Error('Specify a private IPv4 address assigned to this host: npm run dev:lan -- <address>')
}
const port = 8787
const host = `${ip}:${port}`
const origin = `https://${host}`
const subnet = new BlockList()
subnet.addSubnet(ip, Number(nic.cidr.split('/')[1]))

process.umask(0o077)
const dir = `.wrangler/lan/${ip}`
mkdirSync(dir, { recursive: true, mode: 0o700 })
const certFile = `${dir}/cert.pem`
const keyFile = `${dir}/key.pem`
const passwordFile = `${dir}/password`
if (
  !existsSync(certFile) ||
  !existsSync(keyFile) ||
  Date.parse(new X509Certificate(readFileSync(certFile)).validTo) <= Date.now()
) {
  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:P-256',
    '-nodes',
    '-keyout',
    keyFile,
    '-out',
    certFile,
    '-days',
    '30',
    '-subj',
    '/CN=Yellowbird LAN',
    '-addext',
    `subjectAltName=IP:${ip}`,
  ])
}
if (!existsSync(passwordFile)) {
  writeFileSync(passwordFile, randomBytes(24).toString('base64url') + '\n', { flag: 'wx', mode: 0o600 })
}
const password = readFileSync(passwordFile, 'utf8').trim()
if (password.length < 24) throw Error(`Invalid password file: ${passwordFile}`)
const auth = Buffer.from('Basic ' + Buffer.from('yellowbird:' + password).toString('base64'))
const cert = readFileSync(certFile)
const worker = await unstable_dev('worker/local.ts', {
  config: 'wrangler.local.jsonc',
  ip: '127.0.0.1',
  port,
  local: true,
  persistTo: '.wrangler/state',
  vars: { LAN_HOST: host },
  experimental: { forceLocal: true, disableDevRegistry: true },
})
const local = `http://127.0.0.1:${worker.port}`
const server = createServer({ cert, key: readFileSync(keyFile), minVersion: 'TLSv1.2' }, (req, res) => {
  function reject(code) {
    res.writeHead(code, { 'Cache-Control': 'no-store' })
    res.end()
  }
  if (!subnet.check(req.socket.remoteAddress) || req.headers.host !== host) return reject(403)
  const path = req.url
  const machine =
    /^\/(install\.sh|downloads\/[a-f0-9]{64}|v1\/(enroll|agents\/[\w-]+\/(events|heartbeat|configuration)))$/.test(
      path,
    )
  const dashboard =
    /^\/(yellowbird\.svg|assets\/[\w.-]+|api\/(dashboard|canaries(\/[\w-]+(\/token)?)?|alerts\/[\w-]+\/[\w-]+))?$/.test(
      path,
    )
  if (!dashboard && !machine) return reject(404)
  const headers = { 'accept-encoding': 'identity' }
  if (machine) {
    if (req.headers.authorization?.startsWith('Bearer ')) headers.authorization = req.headers.authorization
  } else {
    const supplied = Buffer.from(req.headers.authorization || '')
    if (supplied.length !== auth.length || !timingSafeEqual(supplied, auth)) {
      res.setHeader('WWW-Authenticate', 'Basic realm="Yellowbird LAN"')
      return reject(401)
    }
    if (!['GET', 'HEAD'].includes(req.method)) {
      if (req.headers.origin !== origin || req.headers['x-yellowbird'] !== '1') return reject(403)
      headers.origin = local
      headers['x-yellowbird'] = '1'
    }
  }
  for (const name of ['content-type', 'content-length', 'if-none-match']) {
    if (req.headers[name]) headers[name] = req.headers[name]
  }
  const upstream = request(local + path, { headers, method: req.method }, (response) => {
    response.on('error', () => res.destroy())
    res.writeHead(response.statusCode, response.headers)
    response.pipe(res)
  })
  upstream.on('error', () => (res.headersSent ? res.destroy() : reject(502)))
  res.on('close', () => upstream.destroy())
  req.pipe(upstream)
})

async function stop() {
  server.close()
  server.closeAllConnections()
  await worker.stop()
}
for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, stop)
server.on('error', (err) => {
  console.error(err.message)
  process.exitCode = 1
  stop()
})
server.listen(port, ip, () => {
  console.log(`Yellowbird: ${origin} · username yellowbird · password file ${passwordFile}`)
  console.log(`TLS SHA-256: ${new X509Certificate(cert).fingerprint256}`)
})
