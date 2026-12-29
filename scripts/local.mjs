import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'

if (!existsSync('dist/release.json')) await import('./release.mjs')
const release = JSON.parse(readFileSync('dist/release.json', 'utf8'))
for (const [arch, hash] of Object.entries(release)) {
  execFileSync(
    'node_modules/.bin/wrangler',
    [
      'r2',
      'object',
      'put',
      `yellowbird-local/agents/${hash}`,
      '--file',
      `dist/agents/canary-linux-${arch}`,
      '--local',
      '-c',
      'wrangler.local.jsonc',
    ],
    { stdio: 'inherit' },
  )
}
