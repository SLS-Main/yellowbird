CREATE TABLE canaries (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  location TEXT NOT NULL,
  services TEXT NOT NULL CHECK(json_valid(services)),
  bind_ip TEXT NOT NULL,
  revision INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  enrollment_hash TEXT UNIQUE,
  expires_at INTEGER,
  credential_hash TEXT,
  enrolled_at INTEGER,
  last_seen INTEGER,
  offline_since INTEGER,
  version TEXT,
  architecture TEXT,
  applied_revision TEXT,
  running_services INTEGER
);

CREATE TABLE alerts (
  agent_id TEXT NOT NULL REFERENCES canaries(id) ON DELETE CASCADE,
  id TEXT NOT NULL,
  protocol TEXT NOT NULL,
  action TEXT NOT NULL,
  source TEXT NOT NULL,
  destination TEXT NOT NULL,
  occurred_at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  acknowledged_at INTEGER,
  acknowledged_by TEXT,
  PRIMARY KEY (agent_id, id)
);
CREATE INDEX alerts_recent ON alerts(received_at DESC);
CREATE INDEX alerts_open ON alerts(acknowledged_at, received_at DESC);

-- The conditional transition and alert share one transaction, including
-- when an incoming heartbeat races the scheduled task.
CREATE TRIGGER mark_offline AFTER UPDATE OF offline_since ON canaries
WHEN OLD.offline_since IS NULL AND NEW.offline_since IS NOT NULL
BEGIN
  INSERT INTO alerts(agent_id,id,protocol,action,source,destination,occurred_at,received_at)
  VALUES(NEW.id,lower(hex(randomblob(16))),'health','offline','','',NEW.offline_since,NEW.offline_since);
END;
