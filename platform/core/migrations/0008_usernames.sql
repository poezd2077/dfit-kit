-- Тип индикатора «ник» и результаты проверки ников (OSINT Service + Maigret).

-- Ники, которые раньше сохранялись как «другое» в виде @name, становятся отдельным типом.
-- Отпечаток пересчитывается по той же формуле, что у Hash Service: sha256("тип:значение").
UPDATE indicators x
SET type = 'username',
    value = lower(substr(x.value, 2)),
    hash = encode(sha256(convert_to('username:' || lower(substr(x.value, 2)), 'UTF8')), 'hex')
WHERE x.type = 'other'
  AND x.value ~ '^@[A-Za-z][A-Za-z0-9_]{3,31}$'
  AND x.id = (SELECT min(z.id) FROM indicators z
              WHERE z.incident_id = x.incident_id AND z.type = 'other' AND lower(z.value) = lower(x.value))
  AND NOT EXISTS (SELECT 1 FROM indicators y
                  WHERE y.incident_id = x.incident_id AND y.type = 'username' AND y.value = lower(substr(x.value, 2)));

CREATE TABLE username_osint (
    username   TEXT PRIMARY KEY,
    result     TEXT NOT NULL,            -- найденные профили (JSON)
    checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    checked_by BIGINT REFERENCES users(id)
);
