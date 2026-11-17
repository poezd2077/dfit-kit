-- У инцидентов, заведённых до появления ленты, нет события «создан». Добавляем его
-- задним числом, чтобы лента у старых инцидентов не была пустой.
INSERT INTO incident_events (incident_id, user_id, kind, body, created_at)
SELECT i.id, i.created_by, 'created',
       CASE WHEN i.request_id IS NOT NULL THEN 'по заявке #' || i.request_id ELSE '' END,
       i.created_at
FROM incidents i
WHERE NOT EXISTS (SELECT 1 FROM incident_events e WHERE e.incident_id = i.id AND e.kind = 'created');
