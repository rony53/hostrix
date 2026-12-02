-- +goose Up
-- Phase 4: databases, DNS, FTP/SSH.
ALTER TABLE db_users ADD COLUMN password_hash TEXT NOT NULL DEFAULT '';   -- mysql_native_password hash (never the password)
ALTER TABLE db_users ADD COLUMN max_conns INTEGER NOT NULL DEFAULT 25;
ALTER TABLE dns_zones ADD COLUMN status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','error'));
ALTER TABLE dns_zones ADD COLUMN status_detail TEXT;

INSERT OR IGNORE INTO settings(key,value) VALUES
  ('dns.enabled','0'),
  ('dns.ip',''),
  ('dns.ip6',''),
  ('dns.ns1',''),
  ('dns.ns2',''),
  ('dns.hostmaster',''),
  ('pma.port','2096'),
  ('db.remote_enabled','0');

-- +goose Down
ALTER TABLE dns_zones DROP COLUMN status_detail;
ALTER TABLE dns_zones DROP COLUMN status;
ALTER TABLE db_users DROP COLUMN max_conns;
ALTER TABLE db_users DROP COLUMN password_hash;
