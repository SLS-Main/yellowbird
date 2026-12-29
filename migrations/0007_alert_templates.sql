ALTER TABLE alert_endpoints ADD COLUMN format TEXT NOT NULL DEFAULT 'default'
  CHECK(format IN ('default','text','json'));
ALTER TABLE alert_endpoints ADD COLUMN template TEXT NOT NULL DEFAULT '';
ALTER TABLE alert_endpoints ADD COLUMN subject TEXT NOT NULL DEFAULT '';
