# Outputs and targets

ark-ingest writes session documents to one *sessions output*; everything else (files docs, stats,
dstats, the `fn-<node>` sequence, field docs) always goes to Elasticsearch/OpenSearch (`elasticsearch`),
exactly like upstream capture with the Kafka plugin or an Arkime 7 `sessionsDbUrl`.

| output | selected by | upstream equivalent |
|---|---|---|
| Elasticsearch `_bulk` (default) | nothing set | capture/db.c |
| Kafka | `plugins=kafka.so` (any path, also in `rootPlugins`) | capture/plugins/kafka/kafka.c |
| ClickHouse | `sessionsDbUrl=clickhouse://...` | dev7 capture/db.ch.c |

All outputs are lossless and drive the same accounting: every built document is resolved exactly once
as `docs_ok`, `docs_dup` or `docs_dead_lettered`; the run exits 3 if
`docs_ok + docs_dup + docs_dead_lettered != docs_built`, 4 if anything was dead-lettered. The final
summary line / `--stats-json` report `mode=kafka|clickhouse|es`. The lease worker (`ark-ingest worker`)
waits for the same counters before it completes a lease. Retry settings are shared with the ES sink:
`esRetryForever` (default true: retry until accepted), `esMaxAttempts` (when not forever),
`deadLetterDir` (`<sink>-deadletter.ndjson`, fsynced). Worker-only ES features (drafts, re-parse delete
by query) still act on ES and are not meaningful with Kafka/ClickHouse.

## Kafka (`--features kafka`)

Built only with `cargo build --release --features kafka` (librdkafka 2.x compiled from source and
linked statically; OpenSSL is linked dynamically; needs make + a C compiler + libssl-dev). A config that
enables the plugin on a binary without the feature is a startup error.

Keys (plugin names): `kafkaBootstrapServers` (`;` or `,` list), `kafkaTopic` (default `arkime-json`),
`kafkaSSL`, `kafkaSSLCALocation`, `kafkaSSLCertificateLocation`, `kafkaSSLKeyLocation`,
`kafkaSSLKeyPassword`, `kafkaMsgFormat` and the `[kafka-config]` section (passed verbatim to
librdkafka, wins over everything). Additions: `kafkaSASLMechanism` (PLAIN, SCRAM-SHA-256/512),
`kafkaSASLUsername`, `kafkaSASLPassword` (security.protocol becomes SASL_PLAINTEXT / SASL_SSL).

Message payloads are byte-identical to the plugin's:

- `bulk` (default): an ES `_bulk` body, `{"index":{"_index":"<prefix>sessions3-<suffix>", "_id": "<id>"}}`
  + doc per session, many sessions per message up to `dbBulkSize`;
- `bulk1`: the same with one session per message;
- `doc`: the bare document with `"index"` (and, as Arkime 7 db.c, `"_id"`) inside it, one per message.

Delivery: `enable.idempotence=true` (acks=all, unbounded retries without reordering or duplicates within
a run), `message.timeout.ms=0`, a full local queue blocks the producer instead of dropping (the plugin
gives up after 5 tries), and only the broker's delivery report resolves the documents of a message.
Every message is keyed by the `_id` of its (first) document: deterministic ids (`idMode=deterministic`,
the default) make a re-run's messages carry the same keys, so duplicates across runs are identifiable
(and removable by a compacted topic or the consumer). Tested against Apache Kafka 3.9 (KRaft):
`tests/sinks.rs` (`ARK_TEST_KAFKA=host:port`).

## ClickHouse (Arkime 7 sessions db)

`sessionsDbUrl=clickhouse://[user:pass@]host:8123` (`clickhouses://`, `chttp://`, `chttps://`; https
needs the `es-sink/tls` feature). Keys as dev7: `clickhouseUser`, `clickhousePassword` (used when the url
has no userinfo), `clickhouseDatabase` (arkime), `clickhouseSessionsTable` (sessions3),
`clickhouseMaxBatchDocs` (200), `clickhouseMaxBatchBytes` (4 MiB), `sessionsDbPrefix` (table/index
prefix, default `prefix`). Create the table with dev7 `db/ch.pl --prefix <prefix> http://host:8123 init`
(ClickHouse >= 26.3).

Each batch is the dev7 request: newline-separated documents in the Arkime 7 layout (`"index"` and
`"_id"` after `ethertype`, `*Tokens` fields written by capture with the wordSplit analyzer: lowercase
`[A-Za-z0-9_]+` runs of `http.uri`, `http.host`, `http.useragent`, `dns/email/quic/smb/socks/dhcp/oracle
host`), posted to `/?database=<db>&query=INSERT INTO <db>.<prefix><table> (fields, `_id`, lastPacket)
SELECT data, ... FROM input('data JSON') FORMAT JSONAsObject` (gzip when `compressES`). Unlike dev7
(which logs and drops a failed batch), a batch is retried until ClickHouse answers 200; 4xx errors other
than 401/403/404/408/429 (bad data) dead-letter the batch. Every request carries an
`insert_deduplication_token` derived from the batch bytes, so an ambiguous retry is dropped by tables
with insert deduplication; rows are otherwise identifiable by `_id`.

`schemaVersion` / startup: the ES sessions template version is still checked (db.pl init creates it).

## Arkime 7 / db.pl schema 88+

The ES layout written follows the cluster's `molochDbVersion` (checked at startup, minimum 83):

- `>= 88` (dev7 db.pl, currently 90): an uncompressed pcapng input that is one section with every
  Interface Description Block before the first packet stays in place in `pcapWriteMethod=auto` (the
  Arkime 7 viewer reads it) and its files doc gets `interfaceOffsets`, the file offsets of those IDBs
  (dev7 writer-inplace.c). Other pcapng inputs (several sections, an IDB after a packet, compressed) are
  rewritten as before. Classic pcap files have no `interfaceOffsets`.
- `86`/`87` (Arkime 6, the default target): unchanged byte-for-byte.
- `schemaVersion=N` caps the layout (e.g. `schemaVersion=86` against an upgraded cluster).

Session documents themselves are unchanged between 86 and 90 for ES. Verified against dev7 capture
(b4ebe088a) with `scripts/arkime7-compare.py A B --ignore REGEX` (see PROGRESS.md for the numbers): files
docs identical (incl. `interfaceOffsets` and packetPos of 2- and 3-interface pcapng), ClickHouse rows
identical in the output layer (`index`, `_id` format, tokens, packetPos/fileId); the remaining differences
are dev7 parser changes (new ntlm/smb/socks/ldap/email/... fields, igmp/pim sessions split per group). The
script compares lists as multisets (hash order differs between versions) and resolves fileId/packetPos file
numbers through the files docs.

Not implemented: Postgres as the cluster db (`dbUrl=postgres://`, dev7 #4430); `dbPrefix`; dev7's
per-section files docs for multi-section pcapng.
