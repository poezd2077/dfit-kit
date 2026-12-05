ALTER TABLE jobs DROP CONSTRAINT jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check CHECK(kind IN ('complaint_analysis','osint_mentions','osint_username','model_action','semantic_index','semantic_search'));
ALTER TABLE jobs ADD COLUMN budget_embedding_chars BIGINT NOT NULL DEFAULT 0 CHECK(budget_embedding_chars>=0);
UPDATE settings SET value=(value::jsonb || '{"daily_embedding_chars":2000000}'::jsonb)::text WHERE key='jobs.policy';
INSERT INTO settings(key,value) VALUES('ai.embedding','{"revision":1,"model":"","digest":""}') ON CONFLICT DO NOTHING;
CREATE TABLE complaint_embeddings (
    incident_id BIGINT PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
    model TEXT NOT NULL,
    digest TEXT NOT NULL,
    source_hash TEXT NOT NULL,
    vector REAL[] NOT NULL CHECK(cardinality(vector) BETWEEN 16 AND 2048),
    buckets INTEGER[] NOT NULL CHECK(cardinality(buckets)=8),
    prepared_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX complaint_embeddings_model ON complaint_embeddings(model,digest,incident_id);
CREATE INDEX complaint_embeddings_buckets ON complaint_embeddings USING GIN(buckets);
-- Старый вектор перестаёт участвовать в поиске сразу после изменения исходной записи.
CREATE FUNCTION invalidate_complaint_embedding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM complaint_embeddings WHERE incident_id=NEW.id;
    RETURN NEW;
END; $$;
CREATE TRIGGER complaint_embedding_changed AFTER UPDATE OF title,description,tags,created_by,merged_into ON incidents
FOR EACH ROW EXECUTE FUNCTION invalidate_complaint_embedding();

UPDATE custom_roles SET permissions=array_append(permissions,'semantic.use'),revision=revision+1 WHERE base_role='investigator' AND 'ai.use'=ANY(permissions) AND NOT 'semantic.use'=ANY(permissions);
UPDATE users SET permissions_revision=permissions_revision+1 WHERE custom_role_id IN (SELECT id FROM custom_roles WHERE 'semantic.use'=ANY(permissions));
