-- WISE re-enrich backfill (PLAN §4.7, §8.2): one row per document saved with tag wise-failed.
-- vals = the lookups of the document [{"t": type, "v": value, "m": match field}].
ALTER TABLE wise_retry
    ADD COLUMN interface_id  TEXT,
    ADD COLUMN state         TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','done','failed')),
    ADD COLUMN last_error    TEXT,
    ADD COLUMN job_id        BIGINT,
    ADD COLUMN claimed_by    TEXT,
    ADD COLUMN claimed_until TIMESTAMPTZ,
    ADD COLUMN created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN done_at       TIMESTAMPTZ;
CREATE UNIQUE INDEX wise_retry_doc ON wise_retry (doc_index, doc_id);
CREATE INDEX wise_retry_state ON wise_retry (state, id);
CREATE INDEX wise_retry_if ON wise_retry (interface_id);
