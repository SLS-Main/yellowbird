CREATE TABLE alert_endpoints (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
  actions TEXT NOT NULL CHECK(json_valid(actions)),
  sealed TEXT NOT NULL,
  revision INTEGER NOT NULL DEFAULT 1,
  tested_at INTEGER,
  last_sent INTEGER,
  last_error TEXT,
  last_attempt INTEGER
);

CREATE TABLE alert_deliveries (
  endpoint_id TEXT NOT NULL REFERENCES alert_endpoints(id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL,
  alert_id TEXT NOT NULL,
  due INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  lease TEXT,
  PRIMARY KEY(endpoint_id,agent_id,alert_id),
  FOREIGN KEY(agent_id,alert_id) REFERENCES alerts(agent_id,id) ON DELETE CASCADE
);
CREATE INDEX delivery_due ON alert_deliveries(due) WHERE attempts < 5;
CREATE INDEX delivery_alert ON alert_deliveries(agent_id,alert_id);
CREATE INDEX delivery_lease ON alert_deliveries(lease) WHERE lease IS NOT NULL;

-- Agent events, discovery summaries and offline transitions all enter here.
-- An ignored duplicate alert never fires this trigger.
CREATE TRIGGER queue_deliveries AFTER INSERT ON alerts
BEGIN
  INSERT INTO alert_deliveries(endpoint_id,agent_id,alert_id,due)
    SELECT id,NEW.agent_id,NEW.id,NEW.received_at FROM alert_endpoints
    WHERE enabled=1 AND (json_array_length(actions)=0 OR
      EXISTS (SELECT 1 FROM json_each(actions) WHERE value=NEW.action));
END;

-- Do not reroute an outstanding alert to replacement credentials or a new URL.
CREATE TRIGGER replace_destination AFTER UPDATE OF sealed ON alert_endpoints
WHEN NEW.sealed <> OLD.sealed
BEGIN
  DELETE FROM alert_deliveries WHERE endpoint_id=NEW.id;
END;
