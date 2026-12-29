import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { database } from '../onprem/sqlite.mjs'

test('on-prem batches commit atomically and survive migration checks on restart', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'yb-db-'))
  const file = join(dir, 'test.sqlite')
  let db = database(file, 'migrations')
  t.after(() => {
    db.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const insert = (id) =>
    db
      .prepare(
        `INSERT INTO canaries(id,name,location,services,bind_ip,created_at)
       VALUES(?,'unique','HQ','[]','127.0.0.1',1)`,
      )
      .bind(id)
  assert.throws(() => db.batch([insert('a'), insert('b')]), /UNIQUE/)
  assert.equal(db.prepare('SELECT * FROM canaries').first(), null)
  db.batch([insert('a'), db.prepare('UPDATE canaries SET offline_since=10')])
  db.close()
  db = database(file, 'migrations')
  assert.equal(db.prepare('SELECT action FROM alerts').first().action, 'offline')
  db.prepare('DELETE FROM canaries').run()
  assert.equal(db.prepare('SELECT * FROM alerts').first(), null)
})
