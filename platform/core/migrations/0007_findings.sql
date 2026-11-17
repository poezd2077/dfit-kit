-- Находки Collector Service из открытых источников: очередь на проверку следователю.

CREATE TABLE findings (
    id          BIGSERIAL PRIMARY KEY,
    source      TEXT NOT NULL,              -- feed:openphish, ct, dnstwist, telegram:<канал>
    type        TEXT NOT NULL,              -- тип индикатора
    value       TEXT NOT NULL,              -- значение в том же виде, что в индикаторах
    host        TEXT,                       -- сайт ссылки или домена: по нему сверяем с базой
    matched     TEXT,                       -- на какой бренд похоже
    context     TEXT NOT NULL DEFAULT '',   -- текст поста, причина
    source_url  TEXT,                       -- где найдено
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen        INTEGER NOT NULL DEFAULT 1,
    status      TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'accepted', 'rejected')),
    incident_id BIGINT REFERENCES incidents(id) ON DELETE SET NULL,
    reviewed_by BIGINT REFERENCES users(id),
    reviewed_at TIMESTAMPTZ,
    comment     TEXT NOT NULL DEFAULT '',
    UNIQUE (source, type, value)
);
CREATE INDEX idx_findings_status ON findings(status, last_seen DESC);
CREATE INDEX idx_findings_value ON findings(value);
CREATE INDEX idx_findings_host ON findings(host);
