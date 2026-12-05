ALTER TABLE evidence ADD COLUMN image_mime TEXT GENERATED ALWAYS AS (
    CASE WHEN substring(data FROM 1 FOR 8)=decode('89504e470d0a1a0a','hex') THEN 'image/png'
         WHEN substring(data FROM 1 FOR 3)=decode('ffd8ff','hex') THEN 'image/jpeg' END
) STORED;
CREATE INDEX evidence_sha256 ON evidence(sha256,id);
CREATE INDEX evidence_images ON evidence(id) WHERE image_mime IS NOT NULL;
CREATE TABLE image_fingerprints (
    evidence_id BIGINT PRIMARY KEY REFERENCES evidence(id) ON DELETE CASCADE,
    sha256 TEXT NOT NULL,
    algorithm TEXT NOT NULL CHECK(algorithm='tip-image-v1'),
    state TEXT NOT NULL CHECK(state IN ('ready','invalid')),
    phash BIT(64),dhash BIT(64),pixels_sha256 TEXT,
    width INTEGER,height INTEGER,informative BOOLEAN NOT NULL DEFAULT false,
    prepared_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK(state='invalid' OR (phash IS NOT NULL AND dhash IS NOT NULL AND pixels_sha256 ~ '^[a-f0-9]{64}$' AND width>0 AND height>0))
);
CREATE INDEX image_fingerprints_pixels ON image_fingerprints(pixels_sha256) WHERE state='ready';
ALTER TABLE jobs DROP CONSTRAINT jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check CHECK(kind IN ('complaint_analysis','osint_mentions','osint_username','model_action','semantic_index','semantic_search','image_index','image_search'));
ALTER TABLE jobs DROP CONSTRAINT jobs_resource_group_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_resource_group_check CHECK(resource_group IN ('llm','osint','ocr'));
UPDATE custom_roles SET permissions=array_append(permissions,'images.compare'),revision=revision+1 WHERE base_role='investigator' AND 'evidence.view'=ANY(permissions) AND 'jobs.view'=ANY(permissions) AND NOT 'images.compare'=ANY(permissions);
UPDATE users SET permissions_revision=permissions_revision+1 WHERE custom_role_id IN (SELECT id FROM custom_roles WHERE 'images.compare'=ANY(permissions));
