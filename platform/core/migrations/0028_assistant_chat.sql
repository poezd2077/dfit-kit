CREATE TABLE assistant_threads (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 owner_id BIGINT NOT NULL REFERENCES users(id),
 title TEXT NOT NULL CHECK(char_length(title) BETWEEN 1 AND 120),
 deleted_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX assistant_threads_owner ON assistant_threads(owner_id,id DESC);
CREATE INDEX assistant_incidents_text ON incidents USING GIN(to_tsvector('simple',title||' '||description));
CREATE INDEX assistant_requests_text ON requests USING GIN(to_tsvector('simple',title||' '||description));
CREATE INDEX assistant_findings_text ON findings USING GIN(to_tsvector('simple',value||' '||context));
ALTER TABLE jobs DROP CONSTRAINT jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check CHECK(kind IN ('complaint_analysis','osint_mentions','osint_username','model_action','semantic_index','semantic_search','image_index','image_search','audio_transcribe','model_evaluate','incident_agent','specialist_agent','assistant_chat'));
CREATE INDEX assistant_jobs_thread ON jobs(((payload->>'thread_id')::bigint),id DESC) WHERE kind='assistant_chat';
