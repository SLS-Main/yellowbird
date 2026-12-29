ALTER TABLE alerts ADD COLUMN decoy_hostname TEXT;
ALTER TABLE alerts ADD COLUMN share_name TEXT;
ALTER TABLE alerts ADD COLUMN file_size INTEGER;
ALTER TABLE alerts ADD COLUMN http_method TEXT;
ALTER TABLE alerts ADD COLUMN http_status INTEGER;
