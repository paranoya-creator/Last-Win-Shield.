ALTER TABLE scan_events
  ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS scan_events_user_created_idx
  ON scan_events (user_id, created_at DESC)
  WHERE user_id IS NOT NULL;
