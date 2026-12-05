ALTER TABLE indicators ADD COLUMN observed_at TIMESTAMPTZ;
ALTER TABLE indicators ADD COLUMN time_estimated BOOLEAN NOT NULL DEFAULT false;
-- Для старых связей точное время не сохранилось: оценка явно отмечена.
UPDATE indicators x SET observed_at=i.created_at,time_estimated=true FROM incidents i WHERE i.id=x.incident_id;
ALTER TABLE indicators ALTER COLUMN observed_at SET DEFAULT now();
ALTER TABLE indicators ALTER COLUMN observed_at SET NOT NULL;
CREATE INDEX indicators_observed_at ON indicators(observed_at,id);
