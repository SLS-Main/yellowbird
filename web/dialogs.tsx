import { useEffect, useRef, useState } from 'react'
import { ArrowRight, Check, Copy, KeyRound, Pencil, Terminal, Trash2, X, Download } from 'lucide-react'
import {
  protocols,
  status,
  validateService,
  validateHostname,
  validateICMP,
  defaultICMP,
  type Canary,
  type Service,
  type Protocol,
  type Snapshot,
  type Alert,
  type Installation,
  type Endpoint,
  type EndpointKind,
} from '../worker/model'
import { agent, request, title, targets, affected, icmpType } from './api'
import { Advanced } from './advanced'
import { DestinationForm } from './destinations'

export type Modal =
  | { kind: 'endpoint'; endpoint?: Endpoint; provider?: EndpointKind }
  | { kind: 'removeEndpoint'; endpoint: Endpoint }
  | { kind: 'edit'; canary?: Canary }
  | { kind: 'canary' | 'delete'; canary: Canary }
  | { kind: 'install'; install: Installation }
  | { kind: 'guide' }
  | { kind: 'alert'; alert: Alert }
type Props = {
  modal: Modal
  data: Snapshot
  open: (m: Modal) => void
  close: () => void
  refresh: () => Promise<void>
}
const types = Object.keys(protocols) as Protocol[]
const date = (ms: number | null) => (ms ? new Date(ms).toLocaleString() : 'Never')

export function Dialogs({ modal, data, open, close, refresh }: Props) {
  const ref = useRef<HTMLDialogElement>(null)
  const initial = modal.kind === 'edit' ? modal.canary : undefined
  const original = 'canary' in modal ? modal.canary : undefined
  const canary = data.canaries.find((c) => c.id === original?.id) ?? original
  const [name, setName] = useState(initial?.name ?? '')
  const [location, setLocation] = useState(initial?.location ?? '')
  const [hostname, setHostname] = useState(initial?.hostname ?? '')
  const [address, setAddress] = useState(initial?.bind_ip ?? '0.0.0.0')
  const [icmp, setICMP] = useState(initial?.icmp ?? defaultICMP)
  const [trusted, setTrusted] = useState(icmp.trusted_ips.join(', '))
  const [services, setServices] = useState<Service[]>(
    initial?.services ?? [
      { type: 'http', port: 8080 },
      { type: 'ssh', port: 2222 },
    ],
  )
  const [advanced, setAdvanced] = useState(false)
  const [selected, select] = useState<Protocol>()
  const disabled = useRef(new Map<Protocol, Service>())
  const active =
    services.find((s) => s.type === selected) ?? services.find((s) => s.files?.length) ?? services[0]
  function toggleService(type: Protocol, port: number, service?: Service) {
    if (service) {
      disabled.current.set(type, service)
      setServices(services.filter((s) => s !== service))
    } else {
      setServices([...services, disabled.current.get(type) ?? { type, port }])
      select(type)
    }
  }
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    if (error) ref.current?.scrollTo(0, 0)
  }, [error])
  useEffect(() => {
    const d = ref.current!
    d.showModal()
    return () => d.close()
  }, [])
  async function run(action: () => Promise<void>) {
    setError('')
    setBusy(true)
    try {
      await action()
      await refresh()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const regenerate = (id: string) =>
    run(async () => {
      const install = await request<Installation>(`canaries/${id}/token`, 'POST')
      setCopied(false)
      open({ kind: 'install', install })
    })
  function change(type: Protocol, patch: Partial<Service>) {
    setServices(services.map((s) => (s.type === type ? { ...s, ...patch } : s)))
  }
  const a =
    modal.kind === 'alert'
      ? (data.alerts.find((a) => a.id === modal.alert.id && a.agent_id === modal.alert.agent_id) ??
        modal.alert)
      : null
  const install = modal.kind === 'install' ? modal.install : null
  const upgrade = install?.expires === null
  const target = install && data.canaries.find((c) => c.id === install.id)
  const registered = !upgrade && target?.enrolled_at
  const heading = {
    endpoint: modal.kind === 'endpoint' && modal.endpoint ? 'Edit destination' : 'Add destination',
    removeEndpoint: 'Delete destination?',
    edit: initial ? 'Edit canary' : 'Add canary',
    canary: canary?.name,
    delete: 'Delete canary?',
    install: upgrade ? 'Upgrade on Linux' : 'Install on Linux',
    guide: 'Deployment guide',
    alert: a && title(a),
  }
  return (
    <dialog
      ref={ref}
      className={advanced ? 'advanced-dialog' : ''}
      onCancel={(e) => {
        e.preventDefault()
        if (!busy) close()
      }}
      aria-labelledby="dialog-title"
    >
      <div className="dialog-title">
        <h2 id="dialog-title">{heading[modal.kind]}</h2>
        {modal.kind === 'edit' && (
          <div className="mode-switch" role="group" aria-label="Configuration mode">
            <button type="button" aria-pressed={!advanced} onClick={() => setAdvanced(false)}>
              Simple
            </button>
            <button type="button" aria-pressed={advanced} onClick={() => setAdvanced(true)}>
              Advanced
            </button>
          </div>
        )}
        <button className="icon" aria-label="Close" disabled={busy} onClick={close}>
          <X />
        </button>
      </div>
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      {modal.kind === 'endpoint' && (
        <DestinationForm {...{ busy, run, close }} endpoint={modal.endpoint} provider={modal.provider} />
      )}
      {modal.kind === 'removeEndpoint' && (
        <>
          <p>
            Delete <strong>{modal.endpoint.name}</strong> and its queued deliveries? Your alert history will
            stay in Yellowbird.
          </p>
          <footer>
            <button disabled={busy} onClick={close}>
              Cancel
            </button>
            <button
              className="danger"
              disabled={busy}
              onClick={() =>
                run(async () => {
                  await request(`endpoints/${modal.endpoint.id}`, 'DELETE')
                  close()
                })
              }
            >
              Delete destination
            </button>
          </footer>
        </>
      )}
      {modal.kind === 'edit' && (
        <form
          onSubmit={(e) => {
            e.preventDefault()
            run(async () => {
              const checked = services.map((s) => {
                try {
                  return validateService(s, validateHostname(hostname))
                } catch (err) {
                  setAdvanced(true)
                  select(s.type)
                  throw err
                }
              })
              let policy
              try {
                policy = validateICMP({ ...icmp, trusted_ips: trusted.split(/[,\s]+/).filter(Boolean) })
              } catch (err) {
                setAdvanced(true)
                throw err
              }
              const body = {
                icmp: policy,
                name,
                hostname,
                location,
                bind_ip: address,
                services: checked,
                revision: initial?.revision,
              }
              if (initial) {
                await request('canaries/' + initial.id, 'PUT', body)
                close()
              } else
                open({ kind: 'install', install: await request<Installation>('canaries', 'POST', body) })
            })
          }}
        >
          <div className="config-layout">
            <section>
              <div className="fields">
                <label>
                  Canary name
                  <input
                    required
                    maxLength={64}
                    placeholder="e.g. office-nas"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </label>
                <label>
                  Location
                  <input
                    placeholder="e.g. London HQ"
                    maxLength={80}
                    value={location}
                    onChange={(e) => setLocation(e.target.value)}
                  />
                </label>
              </div>
              <label>
                Listen address
                <input required value={address} onChange={(e) => setAddress(e.target.value)} />
              </label>
              <p>Use an IPv4 address on the host, or 0.0.0.0 for all interfaces.</p>
              {advanced && (
                <>
                  <label>
                    Decoy hostname
                    <input
                      value={hostname}
                      maxLength={253}
                      placeholder="files-01.example.test"
                      onChange={(e) => setHostname(e.target.value)}
                    />
                  </label>
                  <p>Shared by web, SSH, FTP and SMB file services. This leaves Linux and DNS unchanged.</p>
                </>
              )}
              <div className="service-title">
                <h3>Decoy services</h3>
                <span>{services.length} selected</span>
              </div>
              <div className="service-grid">
                {types.map((type) => {
                  const service = services.find((s) => s.type === type)
                  const [label, port] = protocols[type]
                  return (
                    <div key={type} className={service ? 'checked' : ''}>
                      <label>
                        <input
                          type="checkbox"
                          checked={!!service}
                          onChange={() => toggleService(type, port, service)}
                        />
                        {label}
                      </label>
                      <input
                        aria-label={label + ' port'}
                        type="number"
                        min="1"
                        max="65535"
                        required
                        disabled={!service}
                        value={service?.port || (!service ? port : '')}
                        onChange={(e) => change(type, { port: Number(e.target.value) })}
                      />
                    </div>
                  )
                })}
              </div>
              <p>Choose unused ports. Avoid the port used for your SSH session.</p>
              {advanced && (
                <div className="icmp-settings">
                  <label>
                    <input
                      type="checkbox"
                      checked={icmp.enabled}
                      onChange={(e) => setICMP({ ...icmp, enabled: e.target.checked })}
                    />{' '}
                    Detect ICMP requests
                  </label>
                  <p>
                    Monitors all local IPv4 and IPv6 addresses. Requires raw socket access. Linux handles
                    replies.
                  </p>
                  {icmp.enabled && (
                    <>
                      <div className="fields">
                        <label>
                          Probe threshold
                          <input
                            type="number"
                            min="2"
                            max="1000"
                            required
                            value={icmp.threshold || ''}
                            onChange={(e) => setICMP({ ...icmp, threshold: Number(e.target.value) })}
                          />
                        </label>
                        <label>
                          Window (seconds)
                          <input
                            type="number"
                            min="2"
                            max="60"
                            required
                            value={icmp.window_seconds || ''}
                            onChange={(e) => setICMP({ ...icmp, window_seconds: Number(e.target.value) })}
                          />
                        </label>
                      </div>
                      <label>
                        Trusted monitoring IPs
                        <input
                          placeholder="192.0.2.1, 2001:db8::1"
                          value={trusted}
                          onChange={(e) => setTrusted(e.target.value)}
                        />
                      </label>
                      <p>
                        Separate addresses with commas. Exclusions apply only to ICMP. Pings below the
                        threshold still generate a grouped alert.
                      </p>
                    </>
                  )}
                </div>
              )}
              {!advanced && services.some((s) => ['ftp', 'ssh', 'http', 'https'].includes(s.type)) && (
                <details>
                  <summary>Customize banners</summary>
                  {services
                    .filter((s) => ['ftp', 'ssh', 'http', 'https'].includes(s.type))
                    .map((s) => (
                      <label key={s.type}>
                        {protocols[s.type][0]}
                        <input
                          placeholder="Default banner"
                          maxLength={200}
                          value={s.banner || ''}
                          onChange={(e) => change(s.type, { banner: e.target.value })}
                        />
                      </label>
                    ))}
                </details>
              )}
              {!advanced &&
                (hostname ||
                  !icmp.enabled ||
                  trusted ||
                  icmp.threshold !== defaultICMP.threshold ||
                  icmp.window_seconds !== defaultICMP.window_seconds ||
                  services.some(
                    (s) =>
                      s.hostname ||
                      s.files?.length ||
                      s.page ||
                      s.server_version ||
                      s.rdp_security ||
                      s.tls_name,
                  )) && <p>Advanced settings are preserved. Select Advanced to review them.</p>}
              {initial && !services.length && (
                <p className="warning">Saving will disable every listener.</p>
              )}
            </section>
            {advanced && (
              <section className="custom-panel">
                <h3>Service settings</h3>
                {!active ? (
                  <p>Select a service to customize its response.</p>
                ) : (
                  <>
                    <div className="service-tabs" role="group" aria-label="Service settings">
                      {services.map((s) => (
                        <button
                          type="button"
                          key={s.type}
                          aria-pressed={s.type === active.type}
                          onClick={() => select(s.type)}
                        >
                          {protocols[s.type][0]}
                          {s.files?.length ? <span>{s.files.length}</span> : null}
                        </button>
                      ))}
                    </div>
                    <Advanced
                      key={active.type}
                      inherited={hostname}
                      service={active}
                      update={(patch) => change(active.type, patch)}
                    />
                  </>
                )}
              </section>
            )}
          </div>
          <footer>
            <button type="button" disabled={busy} onClick={close}>
              Cancel
            </button>
            <button className="primary" disabled={busy || (!initial && !services.length)}>
              {initial ? 'Save changes' : 'Create canary'}
              <ArrowRight />
            </button>
          </footer>
        </form>
      )}
      {install && (
        <>
          {registered ? (
            <p className="success">
              <Check />
              Enrolled. Check the canary for its first heartbeat.
            </p>
          ) : (
            <>
              {upgrade ? (
                <p>
                  Connect to <b>{target?.name}</b> over SSH and paste this block into Bash. It verifies the
                  existing agent, updates the binary and systemd unit, and enables the service at boot. A
                  restart briefly interrupts decoy services.
                </p>
              ) : (
                <p>
                  Paste this block into Bash on the Linux host with sudo, systemd and curl. It installs and
                  enables the service at boot, or upgrades this same canary in place. Supports x86_64 and
                  ARM64.
                </p>
              )}
              {data.local && (
                <p className="warning">
                  Local preview. The server must be able to reach this HTTPS address and trust its
                  certificate.
                </p>
              )}
              <div className="code">
                <strong>
                  <Terminal />
                  Bash
                </strong>
                <pre>{install.command}</pre>
              </div>
              {upgrade ? (
                <p>
                  Your enrollment, configuration and event queue stay in place. Check the agent version
                  after the next heartbeat.
                </p>
              ) : (
                <p>
                  <KeyRound /> One-time token · expires {date(install.expires)}. Keep this command private.
                  It cannot be retrieved after closing.
                </p>
              )}
            </>
          )}
          <footer>
            <button onClick={close}>Done</button>
            {!registered &&
              (install.expires !== null && data.now >= install.expires ? (
                <button className="primary" onClick={() => regenerate(install.id)}>
                  New token
                </button>
              ) : (
                <button
                  className="primary"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(install.command)
                      setCopied(true)
                    } catch {
                      setError('Clipboard unavailable. Select and copy the full Bash block.')
                    }
                  }}
                >
                  {copied ? (
                    <>
                      <Check />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy />
                      Copy command
                    </>
                  )}
                </button>
              ))}
          </footer>
        </>
      )}
      {modal.kind === 'canary' && canary && (
        <>
          <dl>
            <dt>Status</dt>
            <dd>{status(canary, data.now)}</dd>
            <dt>Location</dt>
            <dd>{canary.location || '—'}</dd>
            <dt>Listen address</dt>
            <dd>{canary.bind_ip}</dd>
            {canary.hostname && (
              <>
                <dt>Decoy hostname</dt>
                <dd>{canary.hostname}</dd>
              </>
            )}
            <dt>Last heartbeat</dt>
            <dd>{date(canary.last_seen)}</dd>
            <dt>Scan detection</dt>
            <dd>
              {canary.scan_coverage
                ? {
                    syn: 'TCP connections + SYN (IPv4 and IPv6)',
                    syn4: 'TCP connections + SYN (IPv4 only)',
                    syn6: 'TCP connections + SYN (IPv6 only)',
                    connect: 'TCP connections only · SYN monitoring unavailable',
                  }[canary.scan_coverage]
                : canary.last_seen
                  ? 'Not reported'
                  : 'Awaiting heartbeat'}
            </dd>
            <dt>ICMP detection</dt>
            <dd>
              {canary.icmp_coverage
                ? {
                    dual: 'IPv4 and IPv6',
                    ipv4: 'IPv4 only',
                    ipv6: 'IPv6 only',
                    disabled: 'Disabled',
                    unavailable: 'Unavailable · check CAP_NET_RAW',
                  }[canary.icmp_coverage]
                : canary.last_seen
                  ? 'Not reported'
                  : 'Awaiting heartbeat'}
            </dd>
            <dt>Agent</dt>
            <dd>{canary.version ? `${canary.version} · ${canary.architecture}` : 'Awaiting heartbeat'}</dd>
            <dt>Configuration</dt>
            <dd>
              {canary.applied_revision === String(canary.revision)
                ? `Synced · ${canary.running_services} running`
                : `Revision ${canary.revision} pending`}
            </dd>
          </dl>
          <h3>Configured services</h3>
          <div className="tags">
            {canary.services.map((s) => (
              <span key={s.type}>
                {protocols[s.type][0]} :{s.port}
                {!!s.files?.length &&
                  ` · ${s.type === 'smb' ? (s.share || 'Public') + ' · ' : ''}${s.files.length} ${s.files.length === 1 ? 'file' : 'files'}`}
              </span>
            ))}
            {!canary.services.length && 'None'}
          </div>
          {!canary.enrolled_at && (
            <p>Generating a new token invalidates the previous installation command.</p>
          )}
          <footer>
            <button className="danger left" onClick={() => open({ kind: 'delete', canary })}>
              <Trash2 />
              Delete
            </button>
            {canary.enrolled_at ? (
              <button
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    const install = await request<Installation>(`canaries/${canary.id}/upgrade`, 'POST')
                    setCopied(false)
                    open({ kind: 'install', install })
                  })
                }
              >
                <Download /> Upgrade agent
              </button>
            ) : (
              <button disabled={busy} onClick={() => regenerate(canary.id)}>
                <KeyRound />
                New token
              </button>
            )}
            <button className="primary" onClick={() => open({ kind: 'edit', canary })}>
              <Pencil />
              Edit
            </button>
          </footer>
        </>
      )}
      {modal.kind === 'delete' && canary && (
        <>
          <p>
            This revokes access for <b>{canary.name}</b> and removes its alerts. Stop the Linux service
            separately. It will keep listening with its last configuration until stopped.
          </p>
          <footer>
            <button onClick={close}>Cancel</button>
            <button
              className="danger"
              disabled={busy}
              onClick={() =>
                run(async () => {
                  await request('canaries/' + canary.id, 'DELETE')
                  close()
                })
              }
            >
              Delete canary
            </button>
          </footer>
        </>
      )}
      {a && (
        <>
          <dl>
            {a.icmp?.agents ? (
              <>
                <dt>Affected canaries</dt>
                <dd>{affected(data, a)}</dd>
              </>
            ) : (
              <>
                <dt>Canary</dt>
                <dd>{agent(data, a)?.name}</dd>
                <dt>Location</dt>
                <dd>{agent(data, a)?.location || '—'}</dd>
              </>
            )}
            <dt>Source</dt>
            <dd>{a.source || '—'}</dd>
            {!a.icmp?.agents && (
              <>
                <dt>Destination</dt>
                <dd>{a.destination || '—'}</dd>
              </>
            )}
            {a.icmp && (
              <>
                <dt>ICMP type</dt>
                <dd>
                  {icmpType(a)} ({a.icmp.type})
                </dd>
                <dt>Requests</dt>
                <dd>{a.icmp.count.toLocaleString()}</dd>
                <dt>{a.icmp.agents ? 'First ping spread' : 'Duration'}</dt>
                <dd>{a.icmp.duration_ms.toLocaleString()} ms</dd>
              </>
            )}
            {a.scan && (
              <>
                <dt>Priority</dt>
                <dd>
                  <span className="scan-priority">High</span>
                </dd>
                <dt>Targeted ports</dt>
                <dd>{targets(a)}</dd>
                {a.scan.ping_before_scan_ms != null && (
                  <>
                    <dt>Prior activity</dt>
                    <dd>Ping {a.scan.ping_before_scan_ms.toLocaleString()} ms before the port scan</dd>
                  </>
                )}
                <dt>Scan duration</dt>
                <dd>{a.scan.duration_ms === 0 ? '<1 ms' : `${a.scan.duration_ms.toLocaleString()} ms`}</dd>
                <dt>Connections</dt>
                <dd>
                  Accepted on {a.scan.connected} of {a.scan.targets.length} ports
                </dd>
              </>
            )}
            {a.decoy_hostname && (
              <>
                <dt>Decoy hostname</dt>
                <dd>{a.decoy_hostname}</dd>
              </>
            )}
            {a.share_name && (
              <>
                <dt>Configured share</dt>
                <dd>{a.share_name}</dd>
              </>
            )}
            {a.http_status && (
              <>
                <dt>HTTP response</dt>
                <dd>{a.http_status}</dd>
              </>
            )}
            {a.decoy_path && (
              <>
                <dt>Virtual path</dt>
                <dd>{a.decoy_path}</dd>
              </>
            )}
            {a.file_size != null && (
              <>
                <dt>File size</dt>
                <dd>{a.file_size.toLocaleString()} bytes</dd>
              </>
            )}
            <dt>Occurred</dt>
            <dd>{date(a.occurred_at)}</dd>
            <dt>Received</dt>
            <dd>{date(a.received_at)}</dd>
            <dt>Status</dt>
            <dd>{a.acknowledged_at ? `Acknowledged by ${a.acknowledged_by || 'admin'}` : 'Open'}</dd>
          </dl>
          {a.icmp && (
            <p>
              {a.icmp.agents ? 'The same source IP pinged multiple canaries within one minute. ' : ''}ICMP
              source addresses can be spoofed. No request payload was stored.
            </p>
          )}
          {a.scan && (
            <p>
              One source contacted multiple decoy ports within 10 seconds. A SYN alone does not confirm the
              source’s identity.
            </p>
          )}
          {a.action === 'syn_probe' && (
            <p>
              The agent saw a TCP SYN without a matching accepted connection within three seconds. This can
              indicate a half-open scan or an interrupted connection.
            </p>
          )}
          {a.action === 'file_download' && (
            <p>The agent sent the entire file. The client may have previewed or saved it.</p>
          )}
          {a.action === 'file_read' && (
            <p>The client read file content. A separate download alert records a complete transfer.</p>
          )}
          <footer>
            <button onClick={close}>Close</button>
            {!a.acknowledged_at && (
              <button
                className="primary"
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    await request(`alerts/${a.agent_id}/${a.id}`, 'POST')
                    close()
                  })
                }
              >
                <Check />
                Acknowledge
              </button>
            )}
          </footer>
        </>
      )}
      {modal.kind === 'guide' && (
        <>
          <h3>1. Configure a canary</h3>
          <p>
            Choose an isolated Linux host. Select decoy services and unused ports on a reachable interface.
            Keep production data and credentials off the host.
          </p>
          <h3>2. Install and enroll</h3>
          <p>
            Paste the generated command into Bash within 15 minutes. It verifies and installs the agent,
            creates a dedicated account and starts the systemd service. A pending canary can issue a
            replacement token.
          </p>
          <h3>3. Verify the connection</h3>
          <p>
            Look for an online status and a synced configuration within a minute. Check{' '}
            <code>journalctl -u canary</code> on the host if a listener does not start. An agent missing for
            over two minutes triggers an offline alert.
          </p>
          <h3>4. Upgrade an existing agent</h3>
          <p>
            Open the enrolled canary and select Upgrade agent. Run the command on its Linux server over SSH.
            It keeps the same canary identity and enables automatic startup after reboot.
          </p>
          <footer>
            <button className="primary" onClick={() => open({ kind: 'edit' })}>
              Add canary
              <ArrowRight />
            </button>
          </footer>
        </>
      )}
    </dialog>
  )
}
