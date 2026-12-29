import { existsSync, readFileSync, writeFileSync } from 'node:fs'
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
}
const unit = readFileSync('packaging/systemd/canary.service', 'utf8')
const template = readFileSync('packaging/install.sh', 'utf8').replace('@UNIT@', unit)
writeFileSync('dist/installer.json', JSON.stringify({ template, hashes, tag: tag || '' }))
