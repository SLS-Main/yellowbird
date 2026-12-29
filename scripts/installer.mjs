import { existsSync, readFileSync, writeFileSync } from 'node:fs'
const path = 'dist/release.json'
if (!existsSync(path)) await import('./release.mjs')
const hashes = JSON.parse(readFileSync(path, 'utf8'))
for (const arch of ['amd64', 'arm64']) {
  if (!/^[a-f0-9]{64}$/.test(hashes[arch])) throw Error(`Missing ${arch} digest`)
}
const unit = readFileSync('packaging/systemd/canary.service', 'utf8')
const template = readFileSync('packaging/install.sh', 'utf8').replace('@UNIT@', unit)
writeFileSync('dist/installer.json', JSON.stringify({ template, hashes }))
