-- Indexes for the administrator console. Additive only; every admin query also works without them.
-- Per-user session and grant counts on the user list.
CREATE INDEX IF NOT EXISTS v3_sessions_user ON v3_sessions(user_id, created_at);
CREATE INDEX IF NOT EXISTS v3_dataset_acl_user ON v3_dataset_acl(user_id);
-- Filtered audit pages walk newest-first by id within one action, user or dataset.
CREATE INDEX IF NOT EXISTS v3_audit_events_action ON v3_audit_events(action, id);
CREATE INDEX IF NOT EXISTS v3_audit_events_user ON v3_audit_events(user_id, id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS v3_audit_events_dataset ON v3_audit_events(dataset_id, id) WHERE dataset_id IS NOT NULL;
