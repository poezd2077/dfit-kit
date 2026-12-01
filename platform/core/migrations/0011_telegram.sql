-- Привязка Telegram и очередь обезличенных уведомлений, общая с транзакцией события.
CREATE TABLE telegram_links (
    user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    chat_id BIGINT UNIQUE,
    code_hash TEXT UNIQUE,
    expires_at TIMESTAMPTZ
);
CREATE TABLE telegram_outbox (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message TEXT NOT NULL,
    path TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX telegram_due ON telegram_outbox(next_at);

CREATE FUNCTION queue_telegram_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE msg TEXT; route TEXT; recipient BIGINT;
BEGIN
    IF TG_TABLE_NAME = 'notifications' THEN
        msg := 'Новое уведомление';
        route := '/profile';
        IF NEW.incident_id IS NOT NULL THEN
            msg := 'Обновление инцидента #' || NEW.incident_id;
            route := '/incidents/' || NEW.incident_id;
        END IF;
        recipient := NEW.user_id;
    ELSIF TG_TABLE_NAME = 'requests' THEN
        msg := 'Новая заявка #' || NEW.id;
        route := '/requests';
    ELSIF TG_TABLE_NAME = 'findings' THEN
        IF TG_OP = 'UPDATE' THEN RETURN NEW; END IF;
        IF NOT EXISTS (SELECT 1 FROM indicators x WHERE x.value = NEW.value
            OR (NEW.host IS NOT NULL AND x.type = 'domain' AND x.value = NEW.host)) THEN RETURN NEW; END IF;
        msg := 'Новая находка #' || NEW.id || ' совпала с базой';
        route := '/findings';
    ELSE
        IF NEW.mentions_at IS NULL OR jsonb_array_length(COALESCE(NEW.mentions::jsonb->'findings', '[]'::jsonb)) = 0 THEN RETURN NEW; END IF;
        IF TG_OP = 'UPDATE' AND NEW.mentions_at IS NOT DISTINCT FROM OLD.mentions_at THEN RETURN NEW; END IF;
        msg := 'Поиск упоминаний нашёл результаты';
        route := '/incidents';
    END IF;
    INSERT INTO telegram_outbox(user_id, message, path)
        SELECT u.id, msg, route FROM users u JOIN telegram_links t ON t.user_id = u.id
        WHERE t.chat_id IS NOT NULL AND (u.id = recipient OR (recipient IS NULL AND u.role IN ('admin', 'investigator')));
    RETURN NEW;
END $$;
CREATE TRIGGER telegram_notification AFTER INSERT ON notifications FOR EACH ROW EXECUTE FUNCTION queue_telegram_event();
CREATE TRIGGER telegram_request AFTER INSERT ON requests FOR EACH ROW EXECUTE FUNCTION queue_telegram_event();
CREATE TRIGGER telegram_finding AFTER INSERT ON findings FOR EACH ROW EXECUTE FUNCTION queue_telegram_event();
CREATE TRIGGER telegram_mentions AFTER INSERT OR UPDATE ON indicator_osint FOR EACH ROW EXECUTE FUNCTION queue_telegram_event();
