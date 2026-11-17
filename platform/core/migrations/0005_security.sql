-- Безопасность: двухфакторный вход и журнал действий, который нельзя править.

ALTER TABLE users
    ADD COLUMN totp_secret    TEXT,
    ADD COLUMN totp_enabled   BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN totp_last_step BIGINT NOT NULL DEFAULT 0;

-- Каждая запись журнала хранит отпечаток, в который входит отпечаток предыдущей.
-- Если запись изменить или удалить в обход запрета, цепочка перестанет сходиться.
ALTER TABLE audit_log
    ADD COLUMN seq  BIGINT UNIQUE,
    ADD COLUMN hash TEXT;

CREATE FUNCTION audit_hash(prev TEXT, seq BIGINT, user_id BIGINT, action TEXT, details TEXT, created_at TIMESTAMPTZ)
RETURNS TEXT LANGUAGE sql IMMUTABLE AS $$
    SELECT encode(sha256(convert_to(
        coalesce(prev, '') || '|' || seq || '|' || coalesce(user_id::text, '') || '|' || action || '|' || details || '|' ||
        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US'), 'UTF8')), 'hex')
$$;

-- Старые записи получают номера и отпечатки по порядку.
DO $$
DECLARE
    r RECORD;
    n BIGINT := 0;
    prev TEXT := '';
BEGIN
    FOR r IN SELECT id, user_id, action, details, created_at FROM audit_log ORDER BY id LOOP
        n := n + 1;
        prev := audit_hash(prev, n, r.user_id, r.action, r.details, r.created_at);
        UPDATE audit_log SET seq = n, hash = prev WHERE id = r.id;
    END LOOP;
END $$;

CREATE FUNCTION audit_chain() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    last_seq BIGINT;
    last_hash TEXT;
BEGIN
    -- Записи нумеруются строго по одной, иначе цепочка разветвится.
    PERFORM pg_advisory_xact_lock(7426001);
    SELECT seq, hash INTO last_seq, last_hash FROM audit_log ORDER BY seq DESC NULLS LAST LIMIT 1;
    NEW.seq := coalesce(last_seq, 0) + 1;
    NEW.hash := audit_hash(last_hash, NEW.seq, NEW.user_id, NEW.action, NEW.details, NEW.created_at);
    RETURN NEW;
END $$;
CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_chain();

CREATE FUNCTION audit_readonly() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'журнал действий нельзя изменять или удалять';
END $$;
CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_readonly();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION audit_readonly();
