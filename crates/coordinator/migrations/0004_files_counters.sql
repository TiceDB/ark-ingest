-- Merged session counters (sessionsStarted/sessionsPresent) of the in-place files docs of a
-- partitioned batch, recorded in the batch-commit transaction and applied to the cluster db
-- afterwards (idempotent: absolute values), so a crash between commit and write cannot lose them.
CREATE TABLE files_counters (
    id               BIGSERIAL PRIMARY KEY,
    interface_id     TEXT NOT NULL REFERENCES interfaces(id) ON DELETE CASCADE,
    node             TEXT NOT NULL,
    num              BIGINT NOT NULL,              -- files doc `<node>-<num>`
    sessions_started BIGINT NOT NULL,
    sessions_present BIGINT NOT NULL,
    cluster_db       TEXT NOT NULL,                -- elasticsearch | postgres
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    handed_out_at    TIMESTAMPTZ,                  -- last given to a worker to apply
    attempts         INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT,
    applied_at       TIMESTAMPTZ
);
CREATE INDEX files_counters_pending ON files_counters (id) WHERE applied_at IS NULL;
CREATE INDEX files_counters_doc ON files_counters (node, num) WHERE applied_at IS NULL;
CREATE INDEX files_counters_applied ON files_counters (applied_at) WHERE applied_at IS NOT NULL;
