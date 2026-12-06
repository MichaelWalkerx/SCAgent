ALTER TABLE scan_tasks
    ALTER COLUMN ecosystems SET DEFAULT '["java","python","php","go","npm","rust","nuget","cpp"]'::jsonb;

ALTER TABLE task_components
    ADD COLUMN IF NOT EXISTS git_commit VARCHAR(64) NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_task_components_git_commit ON task_components(git_commit) WHERE git_commit <> '';
