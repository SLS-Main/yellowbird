import { spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createInterface } from 'node:readline/promises'
import { stdin, stdout } from 'node:process'

const file = 'wrangler.production.json'
const read = (path) => JSON.parse(readFileSync(path, 'utf8'))
const domain = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/
const placeholder = '00000000-0000-0000-0000-000000000000'

export function configuration(account, vars, db = placeholder) {
  const { ADMIN_HOST, AGENT_HOST, ACCESS_ISSUER, ACCESS_AUD } = vars
  if (!/^[a-f0-9]{32}$/.test(account)) throw Error('Expected a 32-character Cloudflare account ID.')
  for (const host of [ADMIN_HOST, AGENT_HOST]) {
    if (
      !domain.test(host) ||
      host.length > 253 ||
      /(^|\.)(example\.(com|org|net)|workers\.dev)$/.test(host)
    )
      throw Error('Use real DNS hostnames without a scheme, path or port.')
  }
  if (ADMIN_HOST === AGENT_HOST) throw Error('Choose different console and agent hostnames.')
  if (!/^https:\/\/[a-z0-9][a-z0-9-]*\.cloudflareaccess\.com$/.test(ACCESS_ISSUER))
    throw Error('Expected a Zero Trust team name or https://TEAM.cloudflareaccess.com.')
  if (!/^[a-f0-9]{64}$/.test(ACCESS_AUD))
    throw Error('Copy the 64-character AUD from the Access application.')
  if (!/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/.test(db)) throw Error('Invalid D1 database ID.')
  const config = read('wrangler.jsonc')
  const name = 'yellowbird-' + createHash('sha256').update(ADMIN_HOST).digest('hex').slice(0, 10)
  config.name = name
  config.account_id = account
  config.routes = [ADMIN_HOST, AGENT_HOST].map((pattern) => ({ pattern, custom_domain: true }))
  config.vars = { ADMIN_HOST, AGENT_HOST, ACCESS_ISSUER, ACCESS_AUD }
  if (typeof vars.ALERT_HOSTS === 'string') config.vars.ALERT_HOSTS = vars.ALERT_HOSTS
  Object.assign(config.d1_databases[0], { database_name: name, database_id: db })
  config.queues.producers[0].queue = config.queues.consumers[0].queue = `${name}-events`
  config.queues.consumers[0].dead_letter_queue = `${name}-dead`
  return config
}

function run(args, { capture = false, input, check = true } = {}) {
  const result = spawnSync(process.execPath, ['node_modules/wrangler/bin/wrangler.js', ...args], {
    env: { ...process.env, WRANGLER_HIDE_BANNER: 'true' },
    encoding: 'utf8',
    input,
    stdio: [input ? 'pipe' : 'inherit', capture ? 'pipe' : 'inherit', check ? 'inherit' : 'ignore'],
  })
  if (result.error) throw result.error
  if (!check) return result.status === 0
  if (result.status !== 0)
    throw Error(`Wrangler ${args[0]} failed. Check authentication with npx wrangler whoami.`)
  return capture ? JSON.parse(result.stdout) : undefined
}

export function provision(config, save, wrangler = run, keyDirectory = 'data') {
  const cli = (args, opts) => wrangler([...args, '-c', file], opts)
  const db = config.d1_databases[0]
  const find = () =>
    cli(['d1', 'list', '--json'], { capture: true }).find((row) => row.name === db.database_name)
  let current = find()
  if (db.database_id !== placeholder && current?.uuid !== db.database_id)
    throw Error('Saved D1 ID does not match the account. Check your deployment config before continuing.')
  if (!current) {
    cli(['d1', 'create', db.database_name, '--no-update-config'])
    current = find()
    if (!current?.uuid) throw Error('D1 is not visible yet. Rerun npm run deploy.')
  }
  db.database_id = current.uuid
  save(config)
  const { queue, dead_letter_queue } = config.queues.consumers[0]
  for (const name of [dead_letter_queue, queue]) {
    if (!cli(['queues', 'info', name], { check: false, capture: true })) cli(['queues', 'create', name])
  }
  cli(['d1', 'migrations', 'apply', 'DB', '--remote', '--force'])
  cli(['deploy', '--no-autoconfig'])
  // Wrangler preserves existing secrets. Only provision a key if none exists.
  const secrets = cli(['secret', 'list', '--format', 'json'], { capture: true })
  if (!secrets.some((s) => s.name === 'ALERT_KEY')) {
    const path = `${keyDirectory}/${config.name}.key`
    mkdirSync(keyDirectory, { recursive: true, mode: 0o700 })
    if (!existsSync(path)) writeFileSync(path, randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 })
    const key = readFileSync(path, 'utf8').trim()
    if (!/^[a-f0-9]{64}$/.test(key)) throw Error(`Invalid key file ${path}`)
    cli(['secret', 'put', 'ALERT_KEY'], { input: key })
    console.log(`Back up ${path} in your password manager. It encrypts alert connections.`)
  }
}

async function settings(dry) {
  if (existsSync(file)) {
    const c = read(file)
    const config = configuration(c.account_id, c.vars, c.d1_databases[0].database_id)
    if (
      c.name !== config.name ||
      (process.env.CLOUDFLARE_ACCOUNT_ID && process.env.CLOUDFLARE_ACCOUNT_ID !== config.account_id)
    )
      throw Error('Console hostname or account changed. Check wrangler.production.json.')
    return config
  }
  if (dry)
    return configuration('0'.repeat(32), {
      ADMIN_HOST: 'console.yellowbird.test',
      AGENT_HOST: 'agents.yellowbird.test',
      ACCESS_ISSUER: 'https://yellowbird-test.cloudflareaccess.com',
      ACCESS_AUD: '0'.repeat(64),
    })
  if (existsSync('wrangler.deploy.jsonc'))
    throw Error('Manual deployment found. Follow the existing fleet instructions in docs/dashboard.md.')
  const rl = createInterface({ input: stdin, output: stdout })
  async function ask(key, prompt) {
    if (process.env[key]) return process.env[key].trim()
    if (!stdin.isTTY) throw Error(`Set ${key} or run interactively.`)
    return (await rl.question(prompt + ': ')).trim()
  }
  try {
    let account = process.env.CLOUDFLARE_ACCOUNT_ID
    if (!account) {
      const { accounts } = run(['whoami', '--json'], { capture: true })
      if (accounts.length === 1) account = accounts[0].id
      else {
        console.table(accounts)
        account = await ask('CLOUDFLARE_ACCOUNT_ID', 'Account ID')
      }
    }
    const ADMIN_HOST = (await ask('ADMIN_HOST', 'Console hostname protected by Access')).toLowerCase()
    const AGENT_HOST = (await ask('AGENT_HOST', 'Agent hostname outside Access')).toLowerCase()
    const team = (await ask('ACCESS_ISSUER', 'Zero Trust team name or issuer'))
      .toLowerCase()
      .replace(/\/$/, '')
    const ACCESS_ISSUER = team.includes('.')
      ? `https://${team.replace(/^https:\/\//, '')}`
      : `https://${team}.cloudflareaccess.com`
    const ACCESS_AUD = await ask('ACCESS_AUD', 'Access application AUD')
    const config = configuration(account, { ADMIN_HOST, AGENT_HOST, ACCESS_ISSUER, ACCESS_AUD })
    console.log(`Deploy ${config.name} to account ${account}: ${ADMIN_HOST} and ${AGENT_HOST}`)
    if (stdin.isTTY && !/^y(es)?$/i.test(await rl.question('Create resources and deploy? [y/N] ')))
      throw Error('Cancelled.')
    return config
  } finally {
    rl.close()
  }
}
async function main() {
  const dry = process.argv[2] === '--dry-run'
  if (process.argv.slice(2).some((a) => a !== '--dry-run'))
    throw Error('Usage: npm run deploy [-- --dry-run]')
  const config = await settings(dry)
  for (const step of ['release', 'build', 'check']) {
    const result = spawnSync(process.execPath, [process.env.npm_execpath, 'run', step], {
      env: { ...process.env, YELLOWBIRD_RELEASE: '' },
      stdio: 'inherit',
    })
    if (result.status !== 0) throw Error(`npm run ${step} failed`)
  }
  const save = (c) => writeFileSync(dry ? 'wrangler.check.json' : file, JSON.stringify(c, null, 2) + '\n')
  save(config)
  run([
    'deploy',
    '--dry-run',
    '--no-autoconfig',
    '--outdir',
    'dist/worker',
    '-c',
    dry ? 'wrangler.check.json' : file,
  ])
  if (dry) return
  provision(config, save)
  console.log(
    `Open https://${config.vars.ADMIN_HOST} and sign in through Access. Check https://${config.vars.AGENT_HOST}/install.sh after DNS and TLS activation.`,
  )
}
if (import.meta.main)
  main().catch((e) => {
    console.error(e.message)
    process.exitCode = 1
  })
