import installer from '../dist/installer.json' with { type: 'json' }
import { requireValue } from './model.ts'

export async function digest(input: string) {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input))
  return Array.from(new Uint8Array(bytes), (v) => v.toString(16).padStart(2, '0')).join('')
}
export function secret(prefix: string) {
  return (
    prefix +
    Array.from(crypto.getRandomValues(new Uint8Array(32)), (v) => v.toString(16).padStart(2, '0')).join('')
  )
}
export const release = installer.hashes as { amd64: string; arm64: string } | null
export const bundled = !installer.tag
export function installScript(origin: string, tag = installer.tag) {
  requireValue(release, 'No agent release published', 503)
  requireValue(!tag || /^agent-v\d+\.\d+\.\d+$/.test(tag), 'Invalid release', 503)
  const download = tag
    ? `https://github.com/SLS-Main/yellowbird/releases/download/${tag}/canary-linux-$arch`
    : '$origin/downloads/$digest'
  return installer.template
    .replace('@DOWNLOAD@', download)
    .replace('@ORIGIN@', origin)
    .replace('@AMD64@', release.amd64)
    .replace('@ARM64@', release.arm64)
}
export async function command(origin: string, id: string, token?: string) {
  requireValue(/^[\w-]+$/.test(id), 'Invalid canary ID')
  requireValue(token === undefined || /^yb_[a-f0-9]{64}$/.test(token), 'Invalid enrollment token')
  const sum = await digest(installScript(origin))
  return `sudo bash <<'YELLOWBIRD'
set -eu
file=$(mktemp)
trap 'rm -f "$file"' EXIT
curl --disable --proto '=https' -fsS --max-time 30 ${origin}/install.sh -o "$file"
echo "${sum}  $file" | sha256sum -c -
bash "$file" '${id}' ${token ? `<<<'${token}'` : '</dev/null'}
YELLOWBIRD`
}
