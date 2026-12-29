import { useRef, useState } from 'react'
import type { Endpoint, EndpointKind, Presentation } from '../worker/model'
import { variables, example, presentation, bodyText, subjectText, jsonAlert } from '../worker/templates'

export function AlertTemplate({ kind, endpoint }: { kind: EndpointKind; endpoint?: Endpoint }) {
  const [format, setFormat] = useState<Presentation['format']>(endpoint?.format ?? 'default')
  const [text, setText] = useState(endpoint?.format === 'text' ? endpoint.template : '{{message}}')
  const [jsonText, setJsonText] = useState(endpoint?.format === 'json' ? endpoint.template : '')
  const [subject, setSubject] = useState(endpoint?.subject ?? '')
  const [sample, setSample] = useState('file_download')
  const textarea = useRef<HTMLTextAreaElement>(null)
  const input = useRef<HTMLInputElement>(null)
  const [editingSubject, focusSubject] = useState(false)
  const json = format === 'json'
  const template = json ? jsonText : text
  const change = json ? setJsonText : setText
  function insert(name: string) {
    const field = editingSubject && input.current ? input.current : textarea.current!
    const start = field.selectionStart ?? field.value.length
    const token = `{{${name}}}`
    const value = field.value.slice(0, start) + token + field.value.slice(field.selectionEnd ?? start)
    if (value.length > field.maxLength) return
    if (field === input.current) setSubject(value)
    else change(value)
    field.focus()
    requestAnimationFrame(() => field.setSelectionRange(start + token.length, start + token.length))
  }
  let preview = '',
    error = ''
  try {
    const p = presentation(kind, { format, template, subject })
    const n = example(sample)
    const title = subjectText(n, p)
    preview = json
      ? JSON.stringify(jsonAlert(n, p), null, 2)
      : `${title ? 'Subject: ' + title + '\n\n' : ''}${bodyText(n, p)}`
  } catch (err) {
    error = (err as Error).message
  }
  return (
    <section className="template-editor">
      <label>
        Alert format
        <select
          name="format"
          value={format}
          onChange={(e) => {
            setFormat(e.target.value as Presentation['format'])
            focusSubject(false)
          }}
        >
          <option value="default">
            {kind === 'webhook' ? 'Default · Yellowbird JSON' : 'Default message'}
          </option>
          <option value="text">Custom text</option>
          {kind === 'webhook' && <option value="json">JSON alert (SIEM)</option>}
        </select>
      </label>
      {format !== 'default' && (
        <>
          {json ? (
            <p>
              Send one JSON object per alert with fields at the top level. Optionally add your own message.
            </p>
          ) : (
            <p>
              Write your own text around variables. Use <code>{'{{message}}'}</code> for the complete
              default alert.
            </p>
          )}
          {kind === 'smtp' && (
            <label>
              Subject template (optional)
              <input
                ref={input}
                name="subject"
                maxLength={180}
                value={subject}
                onFocus={() => focusSubject(true)}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="Use the default subject"
              />
            </label>
          )}
          <div className="template-tools">
            <label htmlFor="message-template">Message template{json ? ' (optional)' : ''}</label>
            <select value="" aria-label="Insert variable" onChange={(e) => insert(e.target.value)}>
              <option disabled value="">
                Insert variable…
              </option>
              {variables.map((name) => (
                <option key={name} value={name}>{`{{${name}}}`}</option>
              ))}
            </select>
          </div>
          <textarea
            id="message-template"
            ref={textarea}
            name="template"
            rows={4}
            value={template}
            maxLength={2048}
            required={!json}
            onFocus={() => focusSubject(false)}
            onChange={(e) => change(e.target.value)}
            placeholder="Investigate {{summary}} on {{canary}}."
          />
          <p>Unavailable fields are blank. Templates are visible to dashboard users.</p>
          <div className="template-tools">
            <strong>Live preview</strong>
            <select aria-label="Sample alert" value={sample} onChange={(e) => setSample(e.target.value)}>
              <option value="file_download">File download</option>
              <option value="http_request">HTTP request</option>
              <option value="port_scan">Port scan</option>
              <option value="icmp_probe">ICMP probe</option>
              <option value="offline">Canary offline</option>
            </select>
          </div>
          {error ? (
            <div role="alert" className="error">
              {error}
            </div>
          ) : (
            <pre aria-label="Message preview">{preview}</pre>
          )}
        </>
      )}
    </section>
  )
}
