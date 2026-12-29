import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
const path = 'dist/release.json'
const tag = process.env.YELLOWBIRD_RELEASE
let hashes
if (tag) {
  if (!/^agent-v\d+\.\d+\.\d+$/.test(tag)) throw Error('Expected a pinned agent-vX.Y.Z release')
  const url = `https://github.com/SLS-Main/yellowbird/releases/download/${tag}/release.json`
  const response = await fetch(url, { signal: AbortSignal.timeout(30000) })
  if (!response.ok) throw Error(`Cannot fetch ${url}: HTTP ${response.status}`)
  hashes = await response.json()
} else {
  if (!existsSync(path)) await import('./release.mjs')
  hashes = JSON.parse(readFileSync(path, 'utf8'))
}
for (const arch of ['amd64', 'arm64']) {
  if (typeof hashes[arch] !== 'string' || !/^[a-f0-9]{64}$/.test(hashes[arch]))
    throw Error(`Missing ${arch} digest`)
  if (!tag) {
    const binary = `dist/agents/canary-linux-${arch}`
    const bytes = readFileSync(binary)
    if (
      bytes.length > 25 * 1024 * 1024 ||
      createHash('sha256').update(bytes).digest('hex') !== hashes[arch]
    )
      throw Error(`Invalid ${arch} binary. Run npm run release before rebuilding.`)
    mkdirSync('dist/dashboard/downloads', { recursive: true })
    copyFileSync(binary, `dist/dashboard/downloads/${hashes[arch]}`)
  }
}
const unit = readFileSync('packaging/systemd/canary.service', 'utf8')
const template = readFileSync('packaging/install.sh', 'utf8').replace('@UNIT@', unit)
writeFileSync('dist/installer.json', JSON.stringify({ template, hashes, tag: tag || '' }))
