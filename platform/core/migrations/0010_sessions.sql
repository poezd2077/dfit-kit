-- Сведения о сессиях для списка «где я вошёл»: когда вошёл, когда был последний запрос, с какого браузера и адреса.
ALTER TABLE sessions
    ADD COLUMN created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN last_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN user_agent TEXT NOT NULL DEFAULT '',
    ADD COLUMN address    TEXT NOT NULL DEFAULT '';
