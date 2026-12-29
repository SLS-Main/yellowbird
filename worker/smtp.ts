export type MailSettings = {
  host: string
  port: 465 | 587
  username: string
  password: string
  from: string
  to: string[]
}

const enc = new TextEncoder()
const base64 = (value: string) => {
  const bytes = enc.encode(value)
  let raw = ''
  for (let i = 0; i < bytes.length; i += 8192) raw += String.fromCharCode(...bytes.subarray(i, i + 8192))
  return btoa(raw)
}

// Fold long or international subjects into RFC 2047 encoded words.
function mailSubject(value: string) {
  if (/^[\x20-\x7e]{1,68}$/.test(value) && !value.includes('=?')) return value
  return (
    value
      .match(/.{1,10}/gu)
      ?.map((chunk) => `=?UTF-8?B?${base64(chunk)}?=`)
      .join('\r\n ') ?? ''
  )
}

// Never propagate remote text: SMTP error messages can contain credentials,
// recipients or excerpts from a message.
export class DeliveryError extends Error {}

export async function sendMail(
  config: MailSettings,
  subject: string,
  body: string,
  dial?: (address: SocketAddress, options: SocketOptions) => Socket,
) {
  const connect = dial ?? (await import('cloudflare:sockets')).connect
  const { host, port, username, password, from, to } = config
  let socket = connect(
    { hostname: host, port },
    { secureTransport: port === 465 ? 'on' : 'starttls', allowHalfOpen: false },
  )
  let reader = socket.readable.getReader()
  let writer = socket.writable.getWriter()
  const decoder = new TextDecoder()
  let buffer = ''
  async function reply(expected: number[]) {
    const lines: string[] = []
    for (;;) {
      while (!buffer.includes('\r\n')) {
        const { value, done } = await reader.read()
        if (done || value.length > 8192 || buffer.length + value.length > 8192)
          throw new DeliveryError('SMTP response incomplete')
        buffer += decoder.decode(value)
      }
      const end = buffer.indexOf('\r\n')
      const line = buffer.slice(0, end)
      buffer = buffer.slice(end + 2)
      const match = /^(\d{3})([ -]|$)/.exec(line)
      if (!match || lines.length >= 64) throw new DeliveryError('Invalid SMTP response')
      if (!expected.includes(Number(match[1])))
        throw new DeliveryError(`SMTP rejected the request (${match[1]})`)
      lines.push(line.slice(4))
      if (match[2] !== '-') {
        if (buffer) throw new DeliveryError('Unexpected SMTP response')
        return lines
      }
    }
  }
  async function command(line: string, ...codes: number[]) {
    await writer.write(enc.encode(line + '\r\n'))
    return reply(codes)
  }
  async function session() {
    await socket.opened
    await reply([220])
    let features = await command('EHLO yellowbird.local', 250)
    if (port === 587) {
      if (!features.some((v) => /^STARTTLS\b/i.test(v))) throw new DeliveryError('SMTP requires STARTTLS')
      await command('STARTTLS', 220)
      reader.releaseLock()
      writer.releaseLock()
      socket = socket.startTls({ expectedServerHostname: host })
      reader = socket.readable.getReader()
      writer = socket.writable.getWriter()
      await socket.opened
      features = await command('EHLO yellowbird.local', 250)
    }
    const auth = features.filter((line) => /^AUTH[ =]/i.test(line)).join(' ')
    if (/\bPLAIN\b/i.test(auth)) {
      await command(`AUTH PLAIN ${base64('\0' + username + '\0' + password)}`, 235)
    } else if (/\bLOGIN\b/i.test(auth)) {
      await command('AUTH LOGIN', 334)
      await command(base64(username), 334)
      await command(base64(password), 235)
    } else throw new DeliveryError('SMTP server must support AUTH PLAIN or LOGIN over TLS')
    await command(`MAIL FROM:<${from}>`, 250)
    for (const target of to) await command(`RCPT TO:<${target}>`, 250, 251)
    await command('DATA', 354)
    const message = [
      `Date: ${new Date().toUTCString()}`,
      `From: Yellowbird <${from}>`,
      `To: ${to.join(', ')}`,
      `Message-ID: <${crypto.randomUUID()}@${from.split('@')[1]}>`,
      `Subject: ${mailSubject(subject)}`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=UTF-8',
      'Content-Transfer-Encoding: base64',
      '',
      ...base64(body).match(/.{1,76}/g)!,
      '.',
    ]
    await command(message.join('\r\n'), 250)
    // A 250 after DATA is final acceptance. A disconnect during QUIT
    // should never cause a duplicate email.
    await writer.write(enc.encode('QUIT\r\n')).catch(() => {})
  }
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    await Promise.race([
      session(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new DeliveryError('SMTP timed out')), 12000)
      }),
    ])
  } finally {
    clearTimeout(timer)
    void socket.close().catch(() => {})
  }
}
