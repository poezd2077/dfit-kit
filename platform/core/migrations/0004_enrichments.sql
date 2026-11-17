-- Сведения о доменах из внешних источников (DNS, RDAP). Храним ответ, чтобы
-- не обращаться наружу повторно: запрос уходит только по кнопке следователя.
CREATE TABLE enrichments (
    host       TEXT PRIMARY KEY,
    data       TEXT NOT NULL,
    fetched_by BIGINT REFERENCES users(id),
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
