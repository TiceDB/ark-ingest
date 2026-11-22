# Outputs and targets

ark-ingest writes session documents to one *sessions output*; everything else (files docs, stats,
dstats, the `fn-<node>` sequence, field docs) goes to the *cluster db*: Elasticsearch/OpenSearch
(`dbUrl`, else `elasticsearch`) or, as Arkime 7, Postgres (`dbUrl=postgres://...`, below). This is the
same split as upstream capture with the Kafka plugin or an Arkime 7 `sessionsDbUrl`.

| output | selected by | upstream equivalent |
|---|---|---|
| Elasticsearch `_bulk` (default) | nothing set, or `sessionsDbUrl=http(s)://` / `elasticsearch://` | capture/db.c |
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

`schemaVersion` / startup: with an Elasticsearch cluster db its sessions template version is still
checked (db.pl init creates it); with a Postgres cluster db there is nothing to check and the current
Arkime 7 layout (90, capped by `schemaVersion`) is written, like dev7.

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

## Postgres cluster db (Arkime 7, `dbUrl=postgres://`)

`dbUrl=postgres://[user[:password]@][host][:port][/dbname][?k=v&...]` (also `postgresql://`) moves the
cluster db to Postgres like dev7 capture/db.pg.c (#4430); the sessions need their own `sessionsDbUrl`
(Elasticsearch/OpenSearch or ClickHouse), as in dev7. Tables are `<dbPrefix><name>`, created at startup
`IF NOT EXISTS` with the dev7 layout and statements:

- `stats`, `dstats`: typed (one column per stats field, `jsonb_populate_record` upsert, dstats' indexed
  columns); `files`, `fields`, `sequence`, `tagger`: `(id TEXT PRIMARY KEY, doc JSONB, version)` with
  generated `f_node/f_name/f_first/f_num/f_locked` columns and indexes on files;
- a files doc is upserted at the file's first written packet and its close update merged in
  (`doc || $2`), `fn-<node>` is seeded at 100 and incremented with `jsonb_set ... RETURNING`; the fields
  table gets only the docs capture defines (no db.pl/viewer docs: the field table's `DB_PL_FIELDS` are
  left out); stats are upserted unversioned like an offline dev7 capture.
- Writes are synchronous; a write whose connection is down is retried with a reconnect up to 30 times a
  second apart (dev7 then loses it, and also drops the droppable file close updates once 500 writes are
  queued, e.g. behind the ~860 field docs of a fresh table; ark-ingest never drops them).

Client: a small synchronous libpq subset (`src/pgdb.rs`, `postgres-protocol` for the wire messages and
SCRAM-SHA-256/MD5): URI form only, keys `host` (name, address or unix socket directory), `hostaddr`,
`port`, `user`, `password`, `dbname`, `sslmode`, `connect_timeout`, `application_name`, the PG*
environment variables and `~/.pgpass`. There is no TLS: `sslmode=require|verify-*` is refused, and so
is a remote host without an explicit `sslmode=disable` (dev7 defaults a remote server to `verify-full`);
use a local socket/loopback (or a TLS proxy). `dbPrefix` must be letters, digits and `_`. The lease
worker (`ark-ingest worker`, re-enrich) still needs an Elasticsearch cluster db.

Verified against dev7 capture b4ebe088a built with libpq (`scripts/arkime7-pg-compare.py`, then
`scripts/arkime7-compare.py --pg-a/--pg-b` for the ClickHouse sessions): same config except the database
(`d7meta_up` vs `d7meta_ours` on Postgres 18) and sessions prefix, `arkimeVersion=7`, the 198 corpus pcaps
plus generated 2-interface, 3-section and IDB-after-packet pcapng (`e2e/mkpcapng.py`,
`e2e/mkpcapng-sections.py`): table schemas (columns, generated columns, indexes), all 202 files docs (incl.
per-section docs, `interfaceOffsets`, close updates and row versions), the sequence and all 863 field docs
identical, stats/dstats rows equal in their run independent columns, and all 880 ClickHouse sessions
identical with their fileId/packetPos resolved through the Postgres files docs.

## `dbPrefix`, `sessionsDbPrefix`, `dbUrl`, `sessionsDbUrl` (Arkime 7 config.c)

- cluster db url: `dbUrl`, else `elasticsearch`, else `localhost:9200`; `elasticsearch://` and
  `opensearch://` (`s` = https) are accepted as http(s);
- cluster prefix (files, stats, dstats, fields, sequence): `dbPrefix`, else `prefix` (default `arkime_`);
- sessions: `sessionsDbUrl`, else the cluster db (which then must be Elasticsearch); sessions prefix:
  `sessionsDbPrefix`, else `prefix` when `sessionsDbUrl` is set, else the cluster prefix. A
  `sessionsDbUrl` naming another Elasticsearch cluster than `dbUrl` gets its own client.

## Multi-section pcapng (Arkime 7)

At schema >= 88 an uncompressed pcapng stays in place whatever its layout (several sections, IDBs after
packets), like dev7 reader-scheme.c: every section whose first IDB opens a new fileInfo slot gets its
own files doc (same `name`, that section's `interfaceOffsets`, `first` = its first packet), created at
its first written packet; packets are positioned by their absolute file offset and reference their
section's file number. The close update of each section carries dev7's slot accounting: `packets` and
`lastTimestamp` of that section, `filesize`/`packetsSize` = the bytes of the 1 MiB read chunks that
started while the section was current. Compressed pcapng is still rewritten; the lease worker keeps
rewriting multi-section files.

## Arkime 7 parser profile (`arkimeVersion=7`)

`arkimeVersion=7` (default `6`) switches the session documents to dev7 capture's (b4ebe088a): new or
changed fields of http (request/responseBodyLen, SIP request lines left to sip), tls (alpn, clientAlpn,
group, alert), certs (sha256, version, signatureAlgorithm, keyLength, exponent, pathLen, altEmail/Uri/Ip,
name caps), ssh (client/serverVersion, negotiated kex/hostKeyAlg/cipher/mac/compression), ntlm (challenge
target info names), smb (SMB1/SMB2 session setup security blobs), socks (version, status, bound
address), ldap (op, result), krb5 (msgType, options, ticketEtype), ntp (stratumNum, poll, precision, root
delay/dispersion, timestamps, extensions, dotted refId), email (reply, date, replyTo, inReplyTo, imap
Message-ID), mqtt payloadLen, ftp responseMsg, dhcp (serverIp, leaseTime, domain, 244 byte minimum),
dns (json size accounting, svcb caps), IPv6 reassembly and dev7's fragment rules (overlapping ip6
fragments and ip4 ones with different bytes drop the datagram, duplicates are ignored, 128 per datagram,
`disableIp6Defrag`), protocols (ah, erspan, esp NAT-T, tcap), classifiers (bgp both
directions, dcerpc data representation, sip request lines), arp.so loaded by default, one session table
per mProtocol, igmp/pim sessions per address pair and lldp/xid/esis/isis per MAC pair, TCP sessions
without a handshake synced on their lowest sequence, and the matching field docs. Parity: 100% vs the
dev7 goldens (`oracle/arkime7/run.sh`, goldens from `oracle/arkime7/gen-goldens.sh`: the corpus plus the
fragment cases of `oracle/arkime7/mkfrags.py`), while the default profile stays 100% vs the Arkime 6
goldens. Not ported: dev7's raw UTF-8 DNS labels (kept as sent when visible, `dns:raw-utf8`), which no
corpus pcap exercises.
