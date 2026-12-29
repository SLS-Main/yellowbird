import { DatabaseSync } from 'node:sqlite'
import { readFileSync, readdirSync } from 'node:fs'

// Only the statement operations used by the shared control plane. Keep batch
// execution synchronous so no other request can enter an open transaction.
export function database(file, migrations) {
  const sql = new DatabaseSync(file)
  function transaction(work) {
    sql.exec('BEGIN IMMEDIATE')
    try {
      const result = work()
      sql.exec('COMMIT')
      return result
    } catch (error) {
      sql.exec('ROLLBACK')
      throw error
    }
  }
  try {
    sql.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL')
    transaction(() => {
      const files = readdirSync(migrations)
        .filter((f) => f.endsWith('.sql'))
        .sort()
      const version = sql.prepare('PRAGMA user_version').get().user_version
      if (!files.length || version > files.length)
        throw Error('Missing migrations or incompatible database version')
      for (const [i, name] of files.entries()) {
        if (!name.startsWith(String(i + 1).padStart(4, '0') + '_'))
          throw Error(`Missing migration before ${name}`)
        if (i >= version) sql.exec(readFileSync(`${migrations}/${name}`, 'utf8'))
      }
      sql.exec(`PRAGMA user_version=${files.length}`)
    })
  } catch (error) {
    sql.close()
    throw error
  }
  return {
    prepare(query) {
      const stmt = sql.prepare(query)
      let params = []
      return {
        bind(...values) {
          params = values
          return this
        },
        first: () => stmt.get(...params) ?? null,
        all: () => ({ results: stmt.all(...params) }),
        run: () => ({ meta: stmt.run(...params) }),
      }
    },
    batch: (statements) => transaction(() => statements.map((stmt) => stmt.all())),
    close: () => sql.close(),
  }
}
