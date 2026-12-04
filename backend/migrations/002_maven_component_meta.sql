ALTER TABLE task_components
    ADD COLUMN IF NOT EXISTS scope             VARCHAR(16) NOT NULL DEFAULT 'compile',
    ADD COLUMN IF NOT EXISTS resolution_source VARCHAR(32) NOT NULL DEFAULT 'STATIC_POM',
    ADD COLUMN IF NOT EXISTS confidence        NUMERIC(3,2) NOT NULL DEFAULT 1.00,
    ADD COLUMN IF NOT EXISTS unresolved_reason TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_task_components_source ON task_components(task_id, resolution_source);
