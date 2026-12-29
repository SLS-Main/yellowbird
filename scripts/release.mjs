import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'

const go = process.env.GO || (existsSync('/usr/local/go/bin/go') ? '/usr/local/go/bin/go' : 'go')
const version = execFileSync('git', ['describe', '--always', '--dirty'], { encoding: 'utf8' }).trim()
mkdirSync('dist/agents', { recursive: true })
const hashes = {}
for (const arch of ['amd64', 'arm64']) {
  const output = `dist/agents/canary-linux-${arch}`
  execFileSync(
    go,
    ['build', '-trimpath', '-ldflags', `-s -w -X main.version=${version}`, '-o', output, './cmd/canary'],
    {
      env: { ...process.env, CGO_ENABLED: '0', GOOS: 'linux', GOARCH: arch },
      stdio: 'inherit',
    },
  )
  hashes[arch] = createHash('sha256').update(readFileSync(output)).digest('hex')
  console.log(`Upload ${output} to R2 object agents/${hashes[arch]}`)
}
writeFileSync('dist/release.json', JSON.stringify(hashes))
