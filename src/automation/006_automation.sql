CREATE TABLE plugin_host_automations (
    owner text NOT NULL,
    id uuid NOT NULL,
    generation uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    input jsonb NOT NULL,
    revision uuid NOT NULL,
    source_instance uuid,
    next_at timestamptz,
    run_slot uuid NOT NULL DEFAULT gen_random_uuid(),
    last_job_id uuid,
    last_run_id uuid,
    PRIMARY KEY (owner, id)
);

CREATE INDEX plugin_host_automation_events ON plugin_host_automations (
    (input->'trigger'->>'source'), (input->'trigger'->>'topic'),
    (input->'trigger'->>'version'), source_instance
) WHERE next_at IS NULL;

CREATE INDEX plugin_host_automation_due ON plugin_host_automations (next_at, generation)
WHERE next_at IS NOT NULL;
