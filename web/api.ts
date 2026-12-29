import { actionDefinition, protocols, type Alert, type Canary, type Snapshot } from '../worker/model'
export async function request<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const response = await fetch('/api/' + path, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-Yellowbird': '1' },
    body: body ? JSON.stringify(body) : undefined,
  })
  if (response.status === 403 || response.redirected)
    throw Error('Access expired. Sign in again by reloading the page.')
  const data = await response.json()
  if (!response.ok) throw Error((data as { error?: string }).error || 'Could not save changes')
  return data as T
}
export function ago(t: number | null, now: number) {
  if (!t) return 'Never'
  const s = Math.max(0, Math.floor((now - t) / 1000))
  if (s < 5) return 'Just now'
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}
export function title(a: Alert) {
  if (a.protocol === 'health') return 'Canary offline'
  if (a.protocol === 'tcp')
    return a.scan?.ping_before_scan_ms != null ? 'Reconnaissance detected' : 'Port scan detected'
  if (a.protocol === 'icmp') {
    if (a.action === 'network_discovery') return 'Network discovery detected'
    const label = actionDefinition(a.action)?.label ?? 'ICMP activity'
    return label[0].toUpperCase() + label.slice(1)
  }
  const method = a.http_method ? `${a.http_method} ` : ''
  return `${protocols[a.protocol][0]} ${method}${actionDefinition(a.action)?.label ?? a.action.replaceAll('_', ' ')}`
}
export function affected(data: Snapshot, a: Alert) {
  return a.icmp?.agents
    ?.map((id) => data.canaries.find((c) => c.id === id)?.name ?? 'Removed canary')
    .join(', ')
}
export function icmpType(a: Alert) {
  return (
    a.icmp &&
    { 8: 'Echo request', 128: 'IPv6 echo request', 13: 'Timestamp request', 17: 'Address mask request' }[
      a.icmp.type
    ]
  )
}
export function targets(a: Alert) {
  return a.scan?.targets.map((t) => `${protocols[t.protocol][0]} :${t.port}`).join(' · ')
}
export function agent(data: Snapshot, a: Alert): Canary | undefined {
  return data.canaries.find((c) => c.id === a.agent_id)
}
