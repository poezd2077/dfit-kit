-- Права читаются с каждым запросом, действующие сессии сразу получают изменения.
ALTER TABLE users ADD COLUMN permissions_revision BIGINT NOT NULL DEFAULT 0;
CREATE TABLE user_permission_settings (
    user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    overrides JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(overrides)='object')
);
