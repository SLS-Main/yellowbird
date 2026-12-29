import { useEffect, useRef, useState } from 'react'
import { FileText, FolderOpen, Plus, Trash2 } from 'lucide-react'
import {
  byteSize,
  protocols,
  supportsHostname,
  greeting,
  type Service,
  type DecoyFile,
} from '../worker/model'

type Props = { service: Service; update: (patch: Partial<Service>) => void }
const greetings = {
  http: ['nginx/1.24.0', 'Apache/2.4.58 (Ubuntu)', 'Microsoft-IIS/10.0'],
  ssh: [
    'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13',
    'SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3',
    'SSH-2.0-OpenSSH_for_Windows_9.5',
  ],
  ftp: ['220 (vsFTPd 3.0.5)', '220 Microsoft FTP Service', '220 ProFTPD Server ready.'],
  mysql: ['8.0.36', '8.4.2', '5.7.44'],
  mssql: ['16.0.1000', '15.0.2000', '14.0.1000'],
}
const examples: Record<string, DecoyFile[]> = {
  Finance: [
    {
      path: 'Readme.txt',
      content:
        'Month-end close\n\nPlease save revised totals in the regional folders by the third business day.\n',
    },
    {
      path: 'Accounts/Outstanding.csv',
      content:
        'Invoice,Vendor,Amount,Due\nINV-3084,Elm Office Supply,2850.00,Net 30\nINV-3106,Kite Logistics,1764.50,Net 45\n',
    },
    {
      path: 'Reports/Forecast.csv',
      content: 'Team,Q1,Q2,Q3,Q4\nRetail,126000,145000,150000,181000\nWholesale,87000,84500,96000,102000\n',
    },
  ],
  'IT operations': [
    {
      path: 'Inventory/Devices.csv',
      content:
        'Asset,Model,Location,Status\nWS-219,T14,East-03,Assigned\nWS-220,T14,East-04,Spare\nPR-041,M404,Front desk,Assigned\n',
    },
    {
      path: 'Backups/Status.log',
      content:
        '01:00:01 Scheduled export started\n01:12:38 Archive complete\n01:14:11 Verification successful\n',
    },
    {
      path: 'Handover.txt',
      content:
        'Thursday change window: 19:00–21:00\nUpdate the asset register after replacing the floor switches.\n',
    },
  ],
  'Supplier portal': [
    {
      path: 'Welcome.txt',
      content:
        'Supplier exchange\n\nDaily reports are retained for 14 days. Contact purchasing for archived orders.\n',
    },
    {
      path: 'Outgoing/Orders.csv',
      content: 'Order,Item,Qty,Status\nPO-3188,BR-22,16,Dispatched\nPO-3204,ST-14,24,Pending\n',
    },
  ],
}

function Files({ service, update }: Props) {
  const files = service.files ?? []
  const [index, select] = useState(0)
  const list = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const container = list.current
    if (!container) return
    const row = container.children[index] as HTMLElement
    if (!row) return
    const offset = row.getBoundingClientRect().top - container.getBoundingClientRect().top
    if (offset < 0) container.scrollTop += offset
    else if (offset + row.offsetHeight > container.clientHeight)
      container.scrollTop += offset + row.offsetHeight - container.clientHeight
  }, [index])
  const active = files[index]
  const size = files.reduce((sum, f) => sum + byteSize(f.content), 0)
  function edit(patch: Partial<DecoyFile>) {
    update({ files: files.map((f, i) => (i === index ? { ...f, ...patch } : f)) })
  }
  function remove() {
    const next = files.filter((_, i) => i !== index)
    update(next.length ? { files: next } : { files: undefined, share: undefined })
    select(Math.max(0, index - 1))
  }
  return (
    <>
      {service.type === 'smb' && (
        <label>
          Share name
          <input
            placeholder="Public"
            maxLength={64}
            value={service.share ?? ''}
            onChange={(e) => update({ share: e.target.value })}
          />
        </label>
      )}
      <div className="file-head">
        <h3>Virtual files</h3>
        <small>
          {files.length}/16 · {(size / 1024).toFixed(1)}/16 KiB
        </small>
        <button
          type="button"
          className="add-file"
          disabled={files.length >= 16}
          onClick={() => {
            update({ files: [...files, { path: '', content: '' }] })
            select(files.length)
          }}
        >
          <Plus />
          Add file
        </button>
      </div>
      {!files.length ? (
        <div className="file-empty">
          <FolderOpen />
          <strong>Start with a file or a sample set</strong>
          <p>Without files, this service only responds to the initial connection.</p>
          <div>
            {Object.entries(examples).map(([name, items]) => (
              <button
                key={name}
                type="button"
                onClick={() => {
                  update({
                    files: items.map((f, i) => ({
                      ...f,
                      modified: new Date(Date.now() - (i * 6 + 3) * 86400000).toISOString().slice(0, 10),
                    })),
                    ...(service.type === 'smb' && !service.share && { share: name }),
                  })
                  select(0)
                }}
              >
                {name}
              </button>
            ))}
          </div>
        </div>
      ) : (
        <>
          <div ref={list} className="file-list">
            {files.map((f, i) => (
              <button type="button" key={i} aria-pressed={i === index} onClick={() => select(i)}>
                <FileText />
                <span>{f.path || 'Untitled file'}</span>
                <small>{byteSize(f.content)} B</small>
              </button>
            ))}
          </div>
          {active && (
            <div className="file-edit">
              <div className="fields">
                <label>
                  File path
                  <input
                    autoComplete="off"
                    maxLength={180}
                    placeholder="Reports/April.csv"
                    value={active.path}
                    onChange={(e) => edit({ path: e.target.value })}
                  />
                </label>
                <label>
                  Modified date
                  <input
                    type="date"
                    min="1980-01-01"
                    max="9999-12-31"
                    value={active.modified ?? ''}
                    onChange={(e) => edit({ modified: e.target.value })}
                  />
                </label>
              </div>
              <label>
                File contents
                <textarea
                  rows={4}
                  spellCheck={false}
                  placeholder="Fictional text or CSV data"
                  value={active.content}
                  onChange={(e) => edit({ content: e.target.value })}
                />
              </label>
              <div className="file-head">
                <small className={byteSize(active.content) > 4096 ? 'danger' : ''}>
                  {byteSize(active.content)} / 4096 bytes
                </small>
                <button type="button" className="danger" onClick={remove}>
                  <Trash2 />
                  Remove file
                </button>
              </div>
            </div>
          )}
          <p>
            Use / to create up to three nested folders. Leave the date blank for one week before startup.
          </p>
        </>
      )}
      <p className="file-note">
        {service.type === 'ftp'
          ? 'Anonymous FTP uses passive data ports.'
          : 'SMB2 guests connect directly to the named share.'}{' '}
        Anyone who connects can read these files. Use fictional data only.
      </p>
    </>
  )
}

export function Advanced({ service, update, inherited }: Props & { inherited: string }) {
  const { type, page } = service
  const host = service.hostname?.trim() || inherited.trim()
  const expand = (value: string) => (host ? value.replaceAll('{hostname}', host) : value)
  const web = type === 'http' || type === 'https'
  const database = type === 'mysql' || type === 'mssql'
  const options =
    type === 'https'
      ? greetings.http
      : type in greetings
        ? greetings[type as keyof typeof greetings]
        : undefined
  const field = database ? 'server_version' : 'banner'
  return (
    <div className="custom-settings">
      {supportsHostname(type) && (
        <label>
          Hostname override
          <input
            value={service.hostname ?? ''}
            maxLength={253}
            placeholder={inherited || 'Use decoy hostname'}
            onChange={(e) => update({ hostname: e.target.value })}
          />
        </label>
      )}
      {type === 'smb' && host && (
        <p className="identity-preview">Guest share · {`\\\\${host}\\${service.share || 'Public'}`}</p>
      )}
      {options && (
        <label>
          {database
            ? 'Server version'
            : web
              ? 'Server header'
              : type === 'ftp'
                ? 'FTP greeting'
                : 'SSH identification'}
          <input
            list="suggestions"
            placeholder={options[0]}
            value={service[field] ?? ''}
            maxLength={database ? 63 : 200}
            onChange={(e) => update({ [field]: e.target.value })}
          />
          <datalist id="suggestions">
            {options.map((v) => (
              <option value={v} key={v} />
            ))}
          </datalist>
        </label>
      )}
      {(type === 'ftp' || type === 'ssh') && (
        <p className="identity-preview">{greeting(type, service.banner ?? '', host)}</p>
      )}
      {type === 'https' && (
        <label>
          Certificate hostname
          <input
            maxLength={253}
            placeholder={host || 'localhost'}
            value={service.tls_name ?? ''}
            onChange={(e) => update({ tls_name: e.target.value })}
          />
        </label>
      )}
      {web && (
        <>
          <div className="fields">
            <label>
              Page title
              <input
                maxLength={160}
                placeholder="Welcome"
                value={page?.title ?? ''}
                onChange={(e) => update({ page: { ...page, title: e.target.value } })}
              />
            </label>
            <label>
              HTTP status
              <select
                value={page?.status ?? 200}
                onChange={(e) => update({ page: { ...page, status: Number(e.target.value) } })}
              >
                <option value={200}>200 OK</option>
                <option value={403}>403 Forbidden</option>
                <option value={404}>404 Not Found</option>
                <option value={503}>503 Unavailable</option>
              </select>
            </label>
          </div>
          <label>
            Page message
            <textarea
              rows={4}
              placeholder="It works!"
              value={page?.message ?? ''}
              onChange={(e) => update({ page: { ...page, message: e.target.value } })}
            />
          </label>
          <p>
            Use <code>{'{hostname}'}</code> in the page or Server header. HTML is escaped.
          </p>
          <div className="page-preview">
            <small>
              Preview · {page?.status ?? 200} {host && `· X-Served-By: ${host}`}
            </small>
            <strong>
              {expand(page?.title || '') ||
                (!page?.message && (page?.status ?? 200) === 200
                  ? 'It works!'
                  : { 200: 'OK', 403: 'Forbidden', 404: 'Not Found', 503: 'Service Unavailable' }[
                      page?.status ?? 200
                    ])}
            </strong>
            <p>{expand(page?.message ?? '')}</p>
          </div>
        </>
      )}
      {type === 'rdp' && (
        <label>
          Negotiation response
          <select
            value={service.rdp_security ?? ''}
            onChange={(e) => update({ rdp_security: e.target.value })}
          >
            <option value="">Connection confirmation</option>
            <option value="tls">Require TLS</option>
            <option value="nla">Require Network Level Authentication</option>
          </select>
        </label>
      )}
      {type === 'smb' || type === 'ftp' ? (
        <Files service={service} update={update} />
      ) : (
        !web && (
          <p>
            {type === 'rdp'
              ? 'The response defines the security requirement.'
              : 'Choose a suggestion or type your own value.'}{' '}
            The connection ends after the initial exchange.
          </p>
        )
      )}
    </div>
  )
}
