-- ark-coordinator control schema (PLAN §8.2). Timestamps of packets are BIGINT nanoseconds since the
-- epoch; wall-clock times are TIMESTAMPTZ from the database clock (single clock for leases).

CREATE TABLE interfaces (
    id            TEXT PRIMARY KEY,
    node_name     TEXT NOT NULL UNIQUE,
    group_no      INTEGER,                       -- current index group (grouped mode), NULL in shared
    class         TEXT NOT NULL,
    max_wait_secs BIGINT,                        -- explicit override; NULL = learned/default
    priority      DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    bytes_per_day BIGINT NOT NULL DEFAULT 0,     -- estimate used for group bin-packing
    policies      JSONB NOT NULL DEFAULT '{}'::jsonb,
    deleting      BOOLEAN NOT NULL DEFAULT false,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Versioned interface -> group mapping; deletion uses the whole history.
CREATE TABLE interface_groups (
    id           BIGSERIAL PRIMARY KEY,
    interface_id TEXT NOT NULL,
    group_no     INTEGER NOT NULL,
    valid_from   TIMESTAMPTZ NOT NULL DEFAULT now(),
    valid_to     TIMESTAMPTZ,
    reason       TEXT
);
CREATE INDEX interface_groups_if ON interface_groups (interface_id);
CREATE UNIQUE INDEX interface_groups_current ON interface_groups (interface_id) WHERE valid_to IS NULL;

-- Interfaces removed by a delete job; the scanner ignores files not newer than deleted_at.
CREATE TABLE interface_tombstones (
    interface_id TEXT PRIMARY KEY,
    node_name    TEXT NOT NULL,
    deleted_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    job_id       BIGINT
);

CREATE TABLE jobs (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT NOT NULL CHECK (kind IN ('ingest','finalize','reparse','delete','reenrich')),
    state        TEXT NOT NULL DEFAULT 'pending'
                 CHECK (state IN ('pending','running','done','failed','cancelled')),
    interface_id TEXT,
    params       JSONB NOT NULL DEFAULT '{}'::jsonb,
    progress     JSONB NOT NULL DEFAULT '{}'::jsonb,
    error        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ
);
CREATE INDEX jobs_state ON jobs (state, kind);
CREATE INDEX jobs_if ON jobs (interface_id);

CREATE TABLE files_ledger (
    id                BIGSERIAL PRIMARY KEY,
    interface_id      TEXT NOT NULL REFERENCES interfaces(id),
    path              TEXT NOT NULL,
    size              BIGINT NOT NULL,
    mtime_ns          BIGINT,
    quick_fingerprint TEXT NOT NULL,             -- blake3(size_le64 || first 1MiB || last 1MiB)
    blake3_full       TEXT,
    sha256            TEXT,                      -- as given by a manifest (not verified)
    status            TEXT NOT NULL CHECK (status IN ('registered','queued','processing','done',
                          'done_with_warnings','done_with_errors','skipped_duplicate','failed')),
    format            TEXT,                      -- pcap | pcapng
    compression       TEXT,                      -- none | gzip | zstd
    linktype          INTEGER,
    snaplen           BIGINT,
    first_ts          BIGINT,                    -- ns, first packet
    last_ts           BIGINT,                    -- ns, last packet (may be unknown until processed)
    last_ts_source    TEXT CHECK (last_ts_source IN ('manifest','tail_scan','worker')),
    sequence          BIGINT,
    final             BOOLEAN NOT NULL DEFAULT false,
    source            TEXT NOT NULL,             -- scanner | manifest
    meta              JSONB,
    duplicate_of      BIGINT REFERENCES files_ledger(id) ON DELETE SET NULL,
    arkime_node       TEXT NOT NULL,
    arkime_file_num   BIGINT,
    packets           BIGINT,
    accounting        JSONB,
    error             TEXT,
    lease_gen         BIGINT,                    -- generation of the lease that processes/processed it
    reparse_job_id    BIGINT REFERENCES jobs(id) ON DELETE SET NULL,
    attempts          INTEGER NOT NULL DEFAULT 0,
    registered_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at        TIMESTAMPTZ,
    completed_at      TIMESTAMPTZ
);
CREATE UNIQUE INDEX files_ledger_path_fp ON files_ledger (path, quick_fingerprint);
CREATE INDEX files_ledger_qfp ON files_ledger (quick_fingerprint);
CREATE INDEX files_ledger_if_status ON files_ledger (interface_id, status);
CREATE INDEX files_ledger_status ON files_ledger (status);

CREATE TABLE streams (
    interface_id       TEXT PRIMARY KEY REFERENCES interfaces(id),
    state              TEXT NOT NULL DEFAULT 'finalized' CHECK (state IN ('waiting','finalized')),
    lease_owner        TEXT,
    lease_gen          BIGINT NOT NULL DEFAULT 0,  -- fencing token, incremented on every grant
    lease_kind         TEXT CHECK (lease_kind IN ('ingest','finalize','reparse')),
    lease_expires      TIMESTAMPTZ,
    leased_at          TIMESTAMPTZ,
    checkpoint_ref     TEXT,
    watermark          BIGINT,                     -- ns
    last_file_id       BIGINT,
    last_file_at       TIMESTAMPTZ,                -- wall clock of the last registered file
    last_complete_at   TIMESTAMPTZ,
    finalize_requested BOOLEAN NOT NULL DEFAULT false,
    finalize_job_id    BIGINT,
    reparse_job_id     BIGINT,
    promotions         INTEGER NOT NULL DEFAULT 0,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE stream_files (
    file_id       BIGINT PRIMARY KEY REFERENCES files_ledger(id) ON DELETE CASCADE,
    interface_id  TEXT NOT NULL,
    order_key     TEXT COLLATE "C" NOT NULL,       -- first_ts | sequence | path, fixed width
    overlap_group BIGINT                           -- id of the first file of the overlap group
);
CREATE INDEX stream_files_order ON stream_files (interface_id, order_key);

CREATE TABLE deadletters (
    id           BIGSERIAL PRIMARY KEY,
    file_id      BIGINT REFERENCES files_ledger(id) ON DELETE CASCADE,
    interface_id TEXT NOT NULL,
    path         TEXT NOT NULL,
    count        BIGINT NOT NULL DEFAULT 0,
    reason       TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX deadletters_if ON deadletters (interface_id);

CREATE TABLE wise_retry (
    id        BIGSERIAL PRIMARY KEY,
    doc_index TEXT NOT NULL,
    doc_id    TEXT NOT NULL,
    vals      JSONB,
    attempts  INTEGER NOT NULL DEFAULT 0
);
