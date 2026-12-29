import { createRemoteJWKSet, jwtVerify } from 'jose'
import { admin, agents, consume, maintain, type Env, type EventMessage } from './api.ts'
import { Problem, requireValue } from './model.ts'

let keys: ReturnType<typeof createRemoteJWKSet> | undefined
async function identity(req: Request, env: Env) {
  const assertion = req.headers.get('Cf-Access-Jwt-Assertion')
  requireValue(
    assertion && /^https:\/\/[\w-]+\.cloudflareaccess\.com$/.test(env.ACCESS_ISSUER) && env.ACCESS_AUD,
    'Access required',
    403,
  )
  keys ??= createRemoteJWKSet(new URL('/cdn-cgi/access/certs', env.ACCESS_ISSUER))
  const result = await jwtVerify(assertion, keys, {
    issuer: env.ACCESS_ISSUER,
    audience: env.ACCESS_AUD,
    algorithms: ['RS256'],
    requiredClaims: ['exp', 'email', 'sub'],
  }).catch(() => null)
  requireValue(typeof result?.payload.email === 'string', 'Access denied', 403)
  return result.payload.email
}

export async function route(req: Request, env: Env, local = false) {
  const url = new URL(req.url)
  if (!local)
    requireValue(
      url.protocol === 'https:' &&
        env.AGENT_HOST !== env.ADMIN_HOST &&
        /^[a-z0-9.-]+$/.test(env.AGENT_HOST),
      'Unknown host',
      404,
    )
  if (local ? /^\/(v1\/|downloads\/|install\.sh$)/.test(url.pathname) : url.host === env.AGENT_HOST)
    return agents(req, env)
  requireValue(local || url.host === env.ADMIN_HOST, 'Unknown host', 404)
  const email = local ? 'admin@yellowbird.local' : await identity(req, env)
  if (url.pathname.startsWith('/api/')) return admin(req, env, email, local)
  requireValue(['GET', 'HEAD'].includes(req.method), 'Method not allowed', 405)
  return env.ASSETS.fetch(req)
}

export async function respond(action: () => Promise<Response>) {
  let res: Response
  try {
    res = await action()
  } catch (err) {
    if (err instanceof Problem) res = Response.json({ error: err.message }, { status: err.status })
    else {
      console.error('Control plane request failed', err instanceof Error ? err.name : 'Unknown error')
      res = Response.json({ error: 'Service unavailable. Try again.' }, { status: 503 })
    }
  }
  const out = new Response(res.body, res)
  out.headers.set('Cache-Control', 'private, no-store')
  out.headers.set('X-Content-Type-Options', 'nosniff')
  out.headers.set('Referrer-Policy', 'no-referrer')
  out.headers.set(
    'Content-Security-Policy',
    "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
  )
  return out
}

export default {
  fetch: (req: Request, env: Env) => respond(() => route(req, env)),
  queue: consume,
  scheduled: (_: ScheduledController, env: Env) => maintain(env),
} satisfies ExportedHandler<Env, EventMessage>
