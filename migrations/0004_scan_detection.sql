ALTER TABLE canaries ADD COLUMN scan_coverage TEXT;
ALTER TABLE alerts ADD COLUMN scan TEXT CHECK(scan IS NULL OR json_valid(scan));
