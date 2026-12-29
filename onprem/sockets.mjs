import { connect as tcp } from 'node:net'
import { connect as tls } from 'node:tls'
import { once } from 'node:events'
import { Duplex } from 'node:stream'

// Adapter for the TLS and STARTTLS operations used by worker/smtp.ts.
export function connect({ hostname, port }, { secureTransport }) {
  const secure = { host: hostname, port, servername: hostname, rejectUnauthorized: true }
  function wrap(socket, encrypted) {
    const opened = once(socket, encrypted ? 'secureConnect' : 'connect')
    const { readable, writable } = Duplex.toWeb(socket)
    return {
      opened,
      readable,
      writable,
      startTls() {
        socket.pause()
        return wrap(tls({ ...secure, socket }), true)
      },
      async close() {
        socket.destroy()
      },
    }
  }
  return secureTransport === 'on' ? wrap(tls(secure), true) : wrap(tcp(port, hostname), false)
}
