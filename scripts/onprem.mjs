import { build } from 'esbuild'
import { cpSync, readFileSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'

if (JSON.parse(readFileSync('dist/installer.json')).tag)
  throw Error('Unset YELLOWBIRD_RELEASE to bundle both Linux agents for offline use.')

const dir = 'dist/onprem'
rmSync(dir, { recursive: true, force: true })
await build({
  entryPoints: ['onprem/server.mjs'],
  outfile: `${dir}/server.mjs`,
  bundle: true,
  platform: 'node',
  target: 'node24',
  format: 'esm',
  alias: { 'cloudflare:sockets': resolve('onprem/sockets.mjs') },
})
cpSync('dist/dashboard', `${dir}/dashboard`, { recursive: true })
cpSync('migrations', `${dir}/migrations`, { recursive: true })
cpSync('onprem/Dockerfile', `${dir}/Dockerfile`)
console.log('Offline bundle ready in dist/onprem. See docs/onprem.md.')
