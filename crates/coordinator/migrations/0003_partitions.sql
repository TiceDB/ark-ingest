-- Hash-partitioned processing of one stream across K workers (PLAN §4.4) and keyed Arkime file
-- numbers for rewritten outputs (stable across crash replays).

-- Number of partitions of the stream's current checkpoint chain (1 = not partitioned).
ALTER TABLE streams ADD COLUMN partitions INTEGER NOT NULL DEFAULT 1;

-- One row per partition of the stream's current partitioned batch. The stream row holds the batch
-- (lease_owner = '~partitioned', lease_gen = batch_gen); each partition is leased separately.
CREATE TABLE stream_partitions (
    interface_id   TEXT NOT NULL REFERENCES interfaces(id) ON DELETE CASCADE,
    part           INTEGER NOT NULL,
    nparts         INTEGER NOT NULL,
    batch_gen      BIGINT NOT NULL,
    kind           TEXT NOT NULL,
    finalize       BOOLEAN NOT NULL,
    lease_owner    TEXT,
    lease_gen      BIGINT NOT NULL,                -- fencing token of the partition lease
    lease_expires  TIMESTAMPTZ,
    checkpoint_ref TEXT,                           -- partition checkpoint (base or progress)
    done           BOOLEAN NOT NULL DEFAULT false,
    result         JSONB,                          -- the partition's complete request
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (interface_id, part)
);

-- Arkime file numbers of rewritten outputs, keyed per input file (first allocation wins).
CREATE TABLE file_nums (
    file_id BIGINT NOT NULL REFERENCES files_ledger(id) ON DELETE CASCADE,
    key     TEXT NOT NULL,
    num     BIGINT NOT NULL,
    PRIMARY KEY (file_id, key)
);
