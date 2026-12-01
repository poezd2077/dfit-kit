-- Старые записи сохраняются: если автор неизвестен, отчёт прямо указывает это.
ALTER TABLE indicator_osint ADD COLUMN offline_by BIGINT REFERENCES users(id);
