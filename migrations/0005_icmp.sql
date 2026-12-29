ALTER TABLE canaries ADD COLUMN icmp TEXT CHECK(icmp IS NULL OR json_valid(icmp));
ALTER TABLE canaries ADD COLUMN icmp_coverage TEXT;
ALTER TABLE alerts ADD COLUMN icmp TEXT CHECK(icmp IS NULL OR json_valid(icmp));
CREATE INDEX alerts_echo ON alerts(source, action, occurred_at)
  WHERE protocol='icmp';

-- Only a newly inserted echo summary can trigger fleet correlation. Queue
-- retries are ignored by the alerts primary key. Use observation times since
-- different canaries can have different reporting windows or be offline.
CREATE TRIGGER detect_discovery AFTER INSERT ON alerts
WHEN NEW.action IN ('ping','icmp_probe')
BEGIN
  -- Extend at most one group. Its first and last observations must remain
  -- within one minute, including when events arrive in reverse order.
  UPDATE alerts SET
    icmp=json_set(icmp,
      '$.agents',json(CASE WHEN EXISTS (SELECT 1 FROM json_each(icmp,'$.agents') WHERE value=NEW.agent_id)
        THEN json_extract(icmp,'$.agents')
        ELSE json_insert(json_extract(icmp,'$.agents'),'$[#]',NEW.agent_id) END),
      '$.count',json_extract(icmp,'$.count')+json_extract(NEW.icmp,'$.count'),
      '$.duration_ms',max(occurred_at+json_extract(icmp,'$.duration_ms'),NEW.occurred_at)-min(occurred_at,NEW.occurred_at)),
    occurred_at=min(occurred_at,NEW.occurred_at)
  WHERE rowid=(
    SELECT rowid FROM alerts WHERE protocol='icmp' AND source=NEW.source AND action='network_discovery'
      AND occurred_at BETWEEN NEW.occurred_at-60000 AND NEW.occurred_at+60000
      AND occurred_at+json_extract(icmp,'$.duration_ms')<=NEW.occurred_at+60000
      AND json_array_length(icmp,'$.agents')<256
    ORDER BY occurred_at DESC LIMIT 1
  );

  INSERT INTO alerts(agent_id,id,protocol,action,source,destination,occurred_at,received_at,icmp)
  SELECT NEW.agent_id,'discovery-'||lower(hex(randomblob(16))),'icmp','network_discovery',NEW.source,'',
    min(occurred_at,NEW.occurred_at),NEW.received_at,
    json_object('agents',json_array(agent_id,NEW.agent_id),'type',json_extract(NEW.icmp,'$.type'),
      'count',json_extract(icmp,'$.count')+json_extract(NEW.icmp,'$.count'),
      'duration_ms',abs(occurred_at-NEW.occurred_at))
  FROM alerts WHERE changes()=0 AND protocol='icmp' AND source=NEW.source AND action IN ('ping','icmp_probe')
    AND agent_id<>NEW.agent_id AND occurred_at BETWEEN NEW.occurred_at-60000 AND NEW.occurred_at+60000
  ORDER BY abs(occurred_at-NEW.occurred_at) LIMIT 1;
END;
