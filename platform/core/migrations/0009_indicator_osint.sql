-- Сведения OSINT Service теперь не только о номерах, но и о почте и ФИО:
-- таблица phone_osint становится indicator_osint с типом индикатора в ключе.
ALTER TABLE phone_osint RENAME TO indicator_osint;
ALTER TABLE indicator_osint RENAME COLUMN phone TO value;
ALTER TABLE indicator_osint ADD COLUMN type TEXT NOT NULL DEFAULT 'phone';
ALTER TABLE indicator_osint ALTER COLUMN type DROP DEFAULT;
ALTER TABLE indicator_osint DROP CONSTRAINT phone_osint_pkey;
ALTER TABLE indicator_osint ADD PRIMARY KEY (type, value);
ALTER INDEX idx_phone_osint_mentions RENAME TO idx_indicator_osint_mentions;
