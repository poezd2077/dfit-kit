-- Сведения о номерах от OSINT Service и настройки платформы.

CREATE TABLE phone_osint (
    phone       TEXT PRIMARY KEY,
    offline     TEXT,                 -- офлайн-анализ номерного диапазона (JSON)
    offline_at  TIMESTAMPTZ,
    mentions    TEXT,                 -- упоминания в открытых источниках (JSON)
    mentions_at TIMESTAMPTZ,
    mentions_by BIGINT REFERENCES users(id)  -- NULL — проверено автоматически
);
CREATE INDEX idx_phone_osint_mentions ON phone_osint(mentions_at);

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
