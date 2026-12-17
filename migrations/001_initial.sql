CREATE TABLE IF NOT EXISTS scan_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  url_sha256 CHAR(64) NOT NULL,
  hostname TEXT,
  risk TEXT NOT NULL CHECK (risk IN ('low', 'medium', 'high', 'unknown')),
  score INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
  reasons TEXT[] NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS scan_events_created_at_idx ON scan_events (created_at DESC);
CREATE INDEX IF NOT EXISTS scan_events_hostname_created_at_idx ON scan_events (hostname, created_at DESC);
