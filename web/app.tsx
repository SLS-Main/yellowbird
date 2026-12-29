import { createRoot } from 'react-dom/client'
import { useState, useEffect, useCallback, useRef } from 'react'
import {
  LayoutDashboard,
  Bird,
  Bell,
  Send,
  Plus,
  ChevronRight,
  ArrowRight,
  RefreshCw,
  PanelLeft,
  Search,
  ListFilter,
  ChevronDown,
  Ellipsis,
  Terminal,
  Database,
  Globe,
  FolderClosed,
  FileDown,
  FileText,
  ShieldX,
  Radar,
  Monitor,
  Server,
  BookOpen,
  X,
  Radio,
  RadioTower,
  CircleAlert,
  WifiOff,
  type LucideIcon,
  TriangleAlert,
} from 'lucide-react'
import {
  actionDefinition,
  actionLabels,
  protocols,
  status,
  type Alert,
  type Canary,
  type Snapshot,
} from '../worker/model'
import { agent, ago, request, title, targets, affected, icmpType } from './api'
import { Chart } from './chart'
import { Dialogs, type Modal } from './dialogs'
import { Destinations } from './destinations'
import './styles.css'

const pages = { Overview: LayoutDashboard, Canaries: Bird, Alerts: Bell, Destinations: Send }
type Page = keyof typeof pages
const pageFromHash = (): Page =>
  Object.hasOwn(pages, location.hash.slice(1)) ? (location.hash.slice(1) as Page) : 'Overview'
type Open = (m: Modal) => void

function Side({
  page,
  go,
  open,
  data,
  close,
}: {
  page: Page
  go: (p: Page) => void
  open: Open
  data?: Snapshot
  close: () => void
}) {
  return (
    <aside>
      <div className="brand">
        <img src="/yellowbird.svg" alt="" />
        Yellowbird
        <button aria-label="Close navigation" className="icon mobile" onClick={close}>
          <X />
        </button>
      </div>
      <nav>
        <small>Workspace</small>
        {Object.entries(pages).map(([p, Icon]) => (
          <button key={p} onClick={() => go(p as Page)} className={page === p ? 'current' : ''}>
            <Icon />
            {p}
            {p === 'Alerts' && !!data?.open && <span className="count">{data.open}</span>}
          </button>
        ))}
      </nav>
      <div className="terrain" aria-hidden="true">
        <svg viewBox="0 0 240 360" preserveAspectRatio="none">
          {Array.from({ length: 33 }, (_, i) => (
            <path
              key={i}
              d={`M-20 ${55 + i * 8} C 40 ${-5 + i * 9} 74 ${217 + i * 5} 148 ${118 + i * 5} S235 ${46 + i * 9} 270 ${60 + i * 7}`}
            />
          ))}
        </svg>
      </div>
      <button className="guide" onClick={() => open({ kind: 'guide' })}>
        <BookOpen />
        Deployment guide
      </button>
      <div className="account">
        <span className="avatar">{data?.email[0].toUpperCase() || 'A'}</span>
        <div>
          <strong>{data?.local ? 'Demo workspace' : 'Administrator'}</strong>
          <span>{data?.email}</span>
        </div>
      </div>
    </aside>
  )
}

function Summary({
  data,
  filter,
  alerts,
}: {
  data: Snapshot
  filter: (value: string) => void
  alerts: () => void
}) {
  const count = (s: string) => data.canaries.filter((c) => status(c, data.now) === s).length
  const total = data.activity
    .filter((a) => a.hour > Math.floor(data.now / 3600000) - 24)
    .reduce((n, b) => n + b.count, 0)
  return (
    <div className="stats">
      {(
        [
          ['Total canaries', data.canaries.length, Bird, 'gold', 'All'],
          ['Online', count('Online'), Radio, 'green', 'Online'],
          ['Offline', count('Offline'), WifiOff, 'gray', 'Offline'],
          ['Alerts (24h)', total, Bell, 'rose', ''],
        ] as [string, number, LucideIcon, string, string][]
      ).map(([label, value, Icon, color, s]) => (
        <button key={label} className="stat panel" onClick={() => (s ? filter(s) : alerts())}>
          <span>{label}</span>
          <b>{value}</b>
          <i className={'tile ' + color}>
            <Icon />
          </i>
        </button>
      ))}
    </div>
  )
}
export function AlertIcon({ a }: { a: Alert }) {
  const Icon =
    a.action === 'file_download'
      ? FileDown
      : a.action.endsWith('_denied')
        ? ShieldX
        : a.action.startsWith('file_')
          ? FileText
          : {
              http: Globe,
              https: Globe,
              ftp: FolderClosed,
              smb: FolderClosed,
              ssh: Terminal,
              mysql: Database,
              mssql: Database,
              rdp: Monitor,
              health: TriangleAlert,
              tcp: Radar,
              icmp: Radio,
            }[a.protocol]
  return (
    <i className={'tile ' + a.protocol}>
      <Icon />
    </i>
  )
}

function AlertList({ data, open, more }: { data: Snapshot; open: Open; more?: () => void }) {
  const [filter, setFilter] = useState('All alerts')
  const [action, setAction] = useState('All actions')
  const [q, setQ] = useState('')
  const alerts = more
    ? data.alerts.slice(0, 4)
    : data.alerts.filter((a) => {
        return (
          (filter === 'All alerts' || (filter === 'Open' ? !a.acknowledged_at : !!a.acknowledged_at)) &&
          (action === 'All actions' ||
            action === title(a) ||
            action === (a.protocol === 'health' ? 'Canary offline' : actionDefinition(a.action)?.label)) &&
          [
            agent(data, a)?.name,
            a.source,
            a.destination,
            title(a),
            a.action,
            a.decoy_path,
            a.decoy_hostname,
            a.share_name,
            a.http_status,
            targets(a),
            a.protocol,
            affected(data, a),
            icmpType(a),
            a.scan ? 'High priority' : '',
          ]
            .join(' ')
            .toLowerCase()
            .includes(q.toLowerCase())
        )
      })
  return (
    <section className={'panel alerts ' + (more ? 'recent' : 'full')}>
      <div className="panel-head">
        {more ? (
          <>
            <h2>Recent alerts</h2>
            <button className="link" onClick={more}>
              View all <ArrowRight />
            </button>
          </>
        ) : (
          <>
            <h2>Latest 100 alerts</h2>
            <div className="tools">
              <SearchBox value={q} set={setQ} placeholder="Search alerts..." />
              <Filter
                label="Filter action"
                values={[
                  'All actions',
                  ...actionLabels,
                  'Network discovery detected',
                  'Reconnaissance detected',
                  'Canary offline',
                ]}
                value={action}
                set={setAction}
              />
              <Filter values={['All alerts', 'Open', 'Acknowledged']} value={filter} set={setFilter} />
            </div>
          </>
        )}
      </div>
      {!alerts.length && (
        <div className="empty">
          <Bell />
          No matching alerts
        </div>
      )}
      {alerts.map((a) => (
        <button
          className="alert-row"
          key={a.id + a.agent_id}
          onClick={() => open({ kind: 'alert', alert: a })}
        >
          <AlertIcon a={a} />
          <span className="alert-text">
            <strong>
              {title(a)}
              {a.scan && <small className="scan-priority">High</small>}
            </strong>
            <span>
              {a.icmp?.agents ? `${a.icmp.agents.length} canaries` : agent(data, a)?.name}
              {a.decoy_path && (
                <>
                  {' '}
                  <em>·</em> {a.decoy_path}
                </>
              )}
              {a.source && (
                <>
                  {' '}
                  <em>·</em> {a.scan || a.icmp ? a.source : a.source.replace(/:\d+$/, '')}
                </>
              )}
              {a.icmp && (
                <>
                  {' '}
                  <em>·</em> {a.icmp.count} {a.icmp.count === 1 ? 'request' : 'requests'}
                </>
              )}
              {a.scan && (
                <>
                  {' '}
                  <em>·</em> {targets(a)}
                </>
              )}
            </span>
          </span>
          {!more && (
            <span className={'pill ' + (a.acknowledged_at ? 'gray' : 'rose')}>
              {a.acknowledged_at ? 'Acknowledged' : 'Open'}
            </span>
          )}
          <time>{ago(a.received_at, data.now)}</time>
          {!more && <ChevronRight />}
        </button>
      ))}
    </section>
  )
}
function SearchBox({
  value,
  set,
  placeholder,
}: {
  value: string
  set: (v: string) => void
  placeholder: string
}) {
  return (
    <label className="search">
      <Search />
      <input
        type="search"
        aria-label={placeholder}
        placeholder={placeholder}
        value={value}
        onChange={(e) => set(e.target.value)}
      />
    </label>
  )
}
function Filter({
  values,
  value,
  set,
  label = 'Filter status',
}: {
  values: string[]
  value: string
  set: (s: string) => void
  label?: string
}) {
  return (
    <label className="select filter">
      <ListFilter />
      <select aria-label={label} value={value} onChange={(e) => set(e.target.value)}>
        {values.map((v) => (
          <option key={v} value={v}>
            {v === 'All' ? 'All statuses' : v[0].toUpperCase() + v.slice(1)}
          </option>
        ))}
      </select>
      <ChevronDown />
    </label>
  )
}
export function Badge({ canary, now }: { canary: Canary; now: number }) {
  const s = status(canary, now)
  return (
    <span className={'pill ' + s}>
      <i />
      {s}
    </span>
  )
}
function Fleet({
  data,
  open,
  value,
  set,
  all,
}: {
  data: Snapshot
  open: Open
  value: string
  set: (s: string) => void
  all: boolean
}) {
  const [q, setQ] = useState('')
  const [offset, setOffset] = useState(0)
  const list = data.canaries.filter(
    (c) =>
      (value === 'All' || status(c, data.now) === value) &&
      `${c.name} ${c.hostname ?? ''} ${c.location} ${c.bind_ip} ${c.services.map((s) => `${s.type} ${s.hostname ?? ''} ${s.share ?? ''}`).join(' ')}`
        .toLowerCase()
        .includes(q.toLowerCase()),
  )
  const size = all ? 20 : 5
  const start = offset >= list.length ? 0 : offset
  return (
    <section className="panel fleet">
      <div className="panel-head">
        <h2>
          {all ? 'All canaries' : 'Canaries'}
          <span className="number">{list.length}</span>
        </h2>
        <div className="tools">
          <SearchBox
            value={q}
            set={(v) => {
              setQ(v)
              setOffset(0)
            }}
            placeholder="Search canaries..."
          />
          <Filter
            value={value}
            values={['All', 'Online', 'Offline', 'Pending', 'Connecting']}
            set={(v) => {
              set(v)
              setOffset(0)
            }}
          />
        </div>
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Canary</th>
              <th>Status</th>
              <th>Location</th>
              <th>Services</th>
              <th>Last seen</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.slice(start, start + size).map((c) => (
              <tr key={c.id} onClick={() => open({ kind: 'canary', canary: c })}>
                <td>
                  <div className="identity">
                    <i className="tile">
                      <Server />
                    </i>
                    <div>
                      <strong>{c.name}</strong>
                      <span>{c.bind_ip === '0.0.0.0' ? 'All interfaces' : c.bind_ip}</span>
                    </div>
                  </div>
                </td>
                <td>
                  <Badge canary={c} now={data.now} />
                </td>
                <td>{c.location || '—'}</td>
                <td>
                  <div className="tags">
                    {c.services.slice(0, 3).map((s) => (
                      <span key={s.type} title={'Port ' + s.port}>
                        {protocols[s.type][0]}
                      </span>
                    ))}
                    {c.services.length > 3 ? (
                      <span>+{c.services.length - 3}</span>
                    ) : !c.services.length ? (
                      'None'
                    ) : (
                      ''
                    )}
                  </div>
                </td>
                <td>{ago(c.last_seen, data.now)}</td>
                <td>
                  <button className="icon" aria-label={'Manage ' + c.name}>
                    <Ellipsis />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!list.length && (
        <div className="empty">
          <Bird />
          {data.canaries.length ? 'No matching canaries' : 'Add your first canary to start monitoring.'}
        </div>
      )}
      {list.length > size && (
        <div className="pagination">
          <span>
            {start + 1}–{Math.min(start + size, list.length)} of {list.length}
          </span>
          <button disabled={!start} onClick={() => setOffset(start - size)}>
            Previous
          </button>
          <button disabled={start + size >= list.length} onClick={() => setOffset(start + size)}>
            Next
          </button>
        </div>
      )}
    </section>
  )
}

const alertKey = (a: Alert) => `${a.agent_id}:${a.id}`

function AlertNotice({
  alerts,
  review,
  dismiss,
}: {
  alerts: Alert[]
  review: () => void
  dismiss: () => void
}) {
  const counts = new Map<string, number>()
  const high = alerts.some((a) => a.scan)
  for (const a of [...alerts].sort((a, b) => Number(!!b.scan) - Number(!!a.scan))) {
    const label = title(a)
    counts.set(label, (counts.get(label) ?? 0) + 1)
  }
  return (
    <div className={'alert-notice' + (high ? ' urgent' : '')} role={high ? 'alert' : 'status'}>
      <Bell />
      <button onClick={review}>
        <strong>
          {high ? 'High priority · ' : ''}
          {alerts.length} new {alerts.length === 1 ? 'alert' : 'alerts'} <ArrowRight />
        </strong>
        <span>{Array.from(counts, ([label, n]) => (n > 1 ? `${label} × ${n}` : label)).join(' · ')}</span>
      </button>
      <button className="icon" aria-label="Dismiss notification" onClick={dismiss}>
        <X />
      </button>
    </div>
  )
}

function App() {
  const [page, setPage] = useState<Page>(pageFromHash)
  const [data, setData] = useState<Snapshot>()
  const [error, setError] = useState('')
  const [modal, show] = useState<Modal>()
  const [sidebar, toggle] = useState(false)
  const [loading, spin] = useState(false)
  const [filter, setFilter] = useState('All')
  const serial = useRef(0)
  const previous = useRef<Snapshot | undefined>(undefined)
  const [notice, setNotice] = useState<Alert[]>([])
  const [reviewKey, resetFilters] = useState(0)
  const refresh = useCallback(async () => {
    const id = ++serial.current
    spin(true)
    try {
      const snapshot = await request<Snapshot>('dashboard')
      if (id === serial.current) {
        const last = previous.current
        if (last) {
          // Older entries can reappear in the latest 100 after a canary is deleted.
          const known = new Set(last.alerts.map(alertKey))
          const oldest = last.alerts.at(-1)?.received_at ?? 0
          setNotice((existing) => {
            const pending = new Set(existing.map(alertKey))
            return snapshot.alerts.filter(
              (a) =>
                !a.acknowledged_at &&
                (pending.has(alertKey(a)) || (!known.has(alertKey(a)) && a.received_at >= oldest)),
            )
          })
        }
        previous.current = snapshot
        setData(snapshot)
        setError('')
      }
    } catch (e) {
      if (id === serial.current) setError((e as Error).message)
    } finally {
      if (id === serial.current) spin(false)
    }
  }, [])
  useEffect(() => {
    refresh()
    const timer = setInterval(() => {
      if (!document.hidden) refresh()
    }, 15000)
    const onVisible = () => {
      if (!document.hidden) refresh()
    }
    document.addEventListener('visibilitychange', onVisible)
    const onHash = () => {
      setPage(pageFromHash())
      show(undefined)
    }
    window.addEventListener('hashchange', onHash)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
      window.removeEventListener('hashchange', onHash)
    }
  }, [refresh])
  useEffect(() => {
    document.title = `Yellowbird — ${page}`
  }, [page])
  function go(p: Page, f = 'All') {
    if (matchMedia('(max-width: 850px)').matches) toggle(false)
    location.hash = p
    setPage(p)
    setFilter(f)
    window.scrollTo(0, 0)
  }
  const open = (m: Modal) => {
    if (matchMedia('(max-width: 850px)').matches) toggle(false)
    show(m)
  }
  return (
    <div className={'app ' + (sidebar ? 'toggled' : '')}>
      <Side {...{ page, data, go, open }} close={() => toggle(false)} />
      {sidebar && <button className="shade mobile" aria-label="Dismiss" onClick={() => toggle(false)} />}
      <main>
        <header>
          <button className="icon" aria-label="Toggle navigation" onClick={() => toggle(!sidebar)}>
            <PanelLeft />
          </button>
          <span className="separator" />
          <span className="crumb">
            Workspace <ChevronRight />
          </span>
          <strong>{page}</strong>
          <div className="right">
            <span className={'live ' + (error ? 'disconnected' : '')}>
              <i />
              {error ? 'Disconnected' : data ? 'Live' : 'Connecting'}
            </span>
            <button
              title="Refresh"
              aria-label="Refresh"
              className={'icon ' + (loading ? 'spin' : '')}
              onClick={refresh}
            >
              <RefreshCw />
            </button>
            <button aria-label="Notifications" className="icon bell" onClick={() => go('Alerts')}>
              <Bell />
              {!!data?.open && <i />}
            </button>
          </div>
        </header>
        <div className="content">
          <div className="title">
            <h1>{page}</h1>
            {page === 'Destinations' ? (
              <button
                className="primary"
                disabled={!data?.endpoints_ready}
                onClick={() => open({ kind: 'endpoint' })}
              >
                <Plus /> Add destination
              </button>
            ) : (
              page !== 'Alerts' && (
                <button className="primary" disabled={!data} onClick={() => open({ kind: 'edit' })}>
                  <Plus />
                  Add canary
                </button>
              )
            )}
          </div>
          {error && (
            <div className="error" role="alert">
              <CircleAlert />
              {error}
              <button onClick={refresh}>Retry</button>
            </div>
          )}
          {data ? (
            <>
              {page === 'Overview' && (
                <>
                  <Summary data={data} filter={(v) => go('Canaries', v)} alerts={() => go('Alerts')} />
                  <div className="middle">
                    <Chart data={data} />
                    <AlertList data={data} open={open} more={() => go('Alerts')} />
                  </div>
                </>
              )}
              {page === 'Destinations' ? (
                <Destinations {...{ data, open, refresh }} />
              ) : page === 'Alerts' ? (
                <AlertList key={reviewKey} {...{ data, open }} />
              ) : (
                <Fleet
                  key={page}
                  {...{ data, open }}
                  all={page === 'Canaries'}
                  value={filter}
                  set={setFilter}
                />
              )}
              {notice.length > 0 && !modal && (
                <AlertNotice
                  alerts={notice}
                  dismiss={() => setNotice([])}
                  review={() => {
                    setNotice([])
                    resetFilters((n) => n + 1)
                    go('Alerts')
                  }}
                />
              )}
              {modal && (
                <Dialogs
                  key={modal.kind}
                  {...{ modal, data, open, refresh }}
                  close={() => show(undefined)}
                />
              )}
            </>
          ) : (
            !error && <div className="empty">Loading fleet…</div>
          )}
        </div>
      </main>
    </div>
  )
}
createRoot(document.getElementById('root')!).render(<App />)
