import { createServer } from 'node:https'
import { randomBytes, timingSafeEqual, X509Certificate } from 'node:crypto'
import { createReadStream, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { resolve, extname } from 'node:path'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { admin, agents, maintain, storeEvents } from '../worker/api.ts'
import { dispatch } from '../worker/endpoints.ts'
import { respond } from '../worker/index.ts'
import { release } from '../worker/installer.ts'
import { requireValue, validateHostname } from '../worker/model.ts'
import { database } from './sqlite.mjs'

function assets(root) {
  const types = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css',
    '.js': 'text/javascript',
    '.svg': 'image/svg+xml',
    '.woff2': 'font/woff2',
  }
  const files = new Set(['/index.html', '/yellowbird.svg'])
  for (const file of readdirSync(`${root}/assets`)) files.add(`/assets/${file}`)
  for (const hash of Object.values(release)) files.add(`/downloads/${hash}`)
  return {
    fetch(input) {
      const { pathname } = new URL(typeof input === 'string' ? input : input.url)
      const path = pathname === '/' ? '/index.html' : pathname
      requireValue(files.has(path), 'Not found', 404)
      return new Response(input.method === 'HEAD' ? null : Readable.toWeb(createReadStream(root + path)), {
        headers: { 'Content-Type': types[extname(path)] ?? 'application/octet-stream' },
      })
    },
  }
}

function settings() {
  const { ADMIN_HOST, AGENT_HOST } = process.env
  const root = resolve('secrets')
  const cert = readFileSync(`${root}/cert.pem`)
  const key = readFileSync(`${root}/key.pem`)
  const leaf = new X509Certificate(cert)
  if (Date.parse(leaf.validFrom) > Date.now() || Date.parse(leaf.validTo) <= Date.now())
    throw Error('Check certificate validity and server time.')
  for (const host of [ADMIN_HOST, AGENT_HOST]) {
    if (!host || host !== host.toLowerCase() || !validateHostname(host) || !leaf.checkHost(host))
      throw Error('Set ADMIN_HOST and AGENT_HOST to lowercase DNS names covered by secrets/cert.pem.')
  }
  if (ADMIN_HOST === AGENT_HOST) throw Error('Use distinct console and agent hostnames.')
  const pass = readFileSync(`${root}/admin.pass`, 'utf8').trim()
  if (!/^[a-f0-9]{64}$/.test(pass)) throw Error('Generate secrets/admin.pass with openssl rand -hex 32.')
  const auth = Buffer.from('Basic ' + Buffer.from(`admin:${pass}`).toString('base64'))
  return { ADMIN_HOST, AGENT_HOST, auth, key, cert }
}

function storage() {
  mkdirSync('data', { recursive: true, mode: 0o700 })
  const file = 'data/yellowbird.sqlite'
  const path = 'data/alert.key'
  if (!existsSync(file) && !existsSync(path))
    writeFileSync(path, randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 })
  const ALERT_KEY = readFileSync(path, 'utf8').trim()
  if (!/^[a-f0-9]{64}$/.test(ALERT_KEY)) throw Error('Restore data/alert.key from backup.')
  return { ALERT_KEY, DB: database(file, resolve(import.meta.dirname, 'migrations')) }
}

async function route(incoming, env, auth) {
  const host = incoming.headers.host?.toLowerCase().replace(/:443$/, '')
  requireValue(host === env.ADMIN_HOST || host === env.AGENT_HOST, 'Unknown host', 404)
  const base = `https://${host}`
  const url = new URL(incoming.url, base)
  requireValue(url.origin === base && incoming.url.startsWith('/'), 'Invalid request', 400)
  const { method, headers } = incoming
  const req = new Request(url, {
    method,
    headers,
    body: method === 'GET' || method === 'HEAD' ? undefined : incoming,
    duplex: 'half',
  })
  if (host === env.AGENT_HOST) return agents(req, env)
  const provided = Buffer.from(headers.authorization ?? '')
  if (provided.length !== auth.length || !timingSafeEqual(provided, auth))
    return new Response('Sign in required', {
      status: 401,
      headers: { 'WWW-Authenticate': 'Basic realm="Yellowbird"' },
    })
  if (url.pathname.startsWith('/api/')) return admin(req, env, 'admin')
  requireValue(method === 'GET' || method === 'HEAD', 'Method not allowed', 405)
  return env.ASSETS.fetch(req)
}

function start() {
  process.umask(0o077)
  const { ADMIN_HOST, AGENT_HOST, auth, key, cert } = settings()
  const env = {
    ADMIN_HOST,
    AGENT_HOST,
    ALERT_HOSTS: process.env.ALERT_HOSTS ?? '',
    privateDestinations: true,
    ASSETS: assets(resolve(import.meta.dirname, 'dashboard')),
    ...storage(),
    EVENTS: {
      // Commit the events and notification rows together before returning 202.
      async sendBatch(items) {
        await storeEvents(items, env.DB)
        schedule(0)
      },
      async send(_, { delaySeconds }) {
        schedule(delaySeconds * 1000)
      },
    },
  }
  let pending,
    running = false,
    nextMaintenance = 0
  function schedule(delay) {
    pending ??= setTimeout(async () => {
      pending = undefined
      if (running) return schedule(2000)
      running = true
      try {
        if (Date.now() >= nextMaintenance) {
          await maintain(env)
          nextMaintenance = Date.now() + 60000
        } else await dispatch(env)
      } catch (error) {
        console.error('Maintenance failed; retrying', error.name)
      } finally {
        running = false
      }
    }, delay)
  }
  const server = createServer(
    { key, cert, minVersion: 'TLSv1.2', requestTimeout: 30000, headersTimeout: 15000 },
    async (req, res) => {
      try {
        const response = await respond(() => route(req, env, auth))
        res.writeHead(response.status, Object.fromEntries(response.headers))
        if (response.body) await pipeline(response.body, res)
        else res.end()
      } catch {
        res.destroy()
      }
    },
  )
  server.setTimeout(60000)
  server.listen(8443, () => {
    console.log(`Yellowbird listening on HTTPS port 8443 for ${ADMIN_HOST} and ${AGENT_HOST}`)
    schedule(0)
    setInterval(() => schedule(0), 15000)
  })
  for (const signal of ['SIGTERM', 'SIGINT'])
    process.once(signal, () =>
      server.close(() => {
        env.DB.close()
        process.exit(0)
      }),
    )
}

start()
