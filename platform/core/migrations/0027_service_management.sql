ALTER TABLE services ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE services ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE services ADD COLUMN deleted_at TIMESTAMPTZ;
ALTER TABLE services ADD COLUMN managed BOOLEAN NOT NULL DEFAULT false;
CREATE TABLE service_events (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 service_name TEXT NOT NULL,
 event TEXT NOT NULL,
 status INTEGER,
 duration_ms BIGINT,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX service_events_lookup ON service_events(service_name,id DESC);
