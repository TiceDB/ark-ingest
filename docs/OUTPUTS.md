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
by query) need Elasticsearch sessions: the worker refuses them with Kafka/ClickHouse.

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
  (dev7 writer-inplace.c); several sections or an IDB after a packet stay in place too (below,
  "Multi-section pcapng"), compressed pcapng is rewritten as before. Classic pcap files have no
  `interfaceOffsets`.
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
`port`, `user`, `password`, `dbname`, `sslmode`, `sslrootcert`, `connect_timeout`, `application_name`,
the PG* environment variables (incl. `PGSSLMODE`, `PGSSLROOTCERT`) and `~/.pgpass`. `dbPrefix` must be
letters, digits and `_`.

TLS (rustls, ring) follows libpq's `sslmode`:

| sslmode | TLS | verified |
|---|---|---|
| `disable` | never | - |
| `allow` | plain first, TLS when the server refuses the plain connection (`hostssl`) | no |
| `prefer` (default) | when the server offers it (SSLRequest); a failed handshake retries plain | no |
| `require` | always, else an error | no, unless a root certificate is given or `~/.postgresql/root.crt` exists (then as verify-ca) |
| `verify-ca` | always | chain against the root certificate |
| `verify-full` | always | chain and host name (DNS name or IP address in the certificate) |

`sslrootcert` is a PEM file (several certificates allowed) or `system` (the OS store: `SSL_CERT_FILE`,
else the distribution bundle such as `/etc/ssl/certs/ca-certificates.crt`); without it the verify modes
use `~/.postgresql/root.crt` and fail when it is missing. `sslrootcert=system` only with `verify-full`
(libpq 16). Like dev7 db.pg.c, a remote host (not loopback or a socket) without `sslmode` gets
`sslmode=verify-full` and `sslrootcert=system`. Unix sockets never use TLS. Client certificates
(`sslcert`/`sslkey`), `sslnegotiation=direct` and channel binding (`SCRAM-SHA-256-PLUS`) are not
supported. Tested with `tests/pg_tls.rs` against a Postgres 18 cluster with `ssl = on` and a `hostssl`-only
pg_hba (a throwaway cluster: `pg_createcluster 18 arktls -p 5544`, a self-signed CA + server certificate
for `localhost` in `ssl_cert_file`/`ssl_key_file`, then `ARK_TEST_PG_TLS=postgres://u:p@localhost:5544/db
ARK_TEST_PG_TLS_CA=ca.crt ARK_TEST_PG_TLS_OTHER_CA=other.crt cargo test --release --test pg_tls`):
require, prefer, allow (falls back to TLS), disable (refused by `hostssl`), verify-full by name and its
refusal for an IP the certificate doesn't name, verify-ca, require with a root certificate, a wrong CA
refused in every verifying mode, and the cluster db tables over verify-full.

The lease worker (`ark-ingest worker`) runs with a Postgres cluster db too: files docs (in place, per
pcapng section, rewritten outputs), the `fn-<node>` sequence, fields and stats go to Postgres, the
sessions to `sessionsDbUrl` (Elasticsearch or ClickHouse). Replays keep an existing in-place files doc
(`INSERT ... ON CONFLICT DO NOTHING`), the crash cleanup of partial rewritten outputs reads and deletes
their Postgres rows, and the merged session counters of a partitioned batch are recorded in the
coordinator's database with the batch commit and written by the coordinator when its
`elasticsearch.clusterDbUrl` names the cluster db (retried by its job runner), else by the worker that
completes the last partition; until a worker acknowledges them they are handed to later lease requests
of workers with a Postgres cluster db (`leases.filesCountersResendSeconds`), so a crash right after the
complete loses nothing.
Drafts and re-parse leases (and `ark-ingest reenrich`) need Elasticsearch sessions. The coordinator's
node delete job removes the node's Postgres rows (files docs, `fn-<node>`, stats, dstats) when
`elasticsearch.clusterDbUrl` names the cluster db (TLS like the worker's: libpq `sslmode`/`sslrootcert`,
remote default `verify-full`; also for its own `database.url`, default `prefer`;
`crates/coordinator/tests/pg_tls.rs`); `crates/coordinator/tests/delete_es.rs`
`delete_interface_job_pg_cluster`.
Tested by `tests/worker/wtest.py --only pgsplit,pgpart,pgchaos` (see PROGRESS.md).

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
started while the section was current. Compressed pcapng is still rewritten. The lease worker does
the same: the first section's files doc takes the file's ledger number, section k > 0 a number recorded
with the coordinator under key `sec<k>` before use (shared by the partitions of a partitioned stream,
which report one session-counter entry per section), `first` of a later section is its first record (read
from the section's header blocks and first packet block only), and the close updates per section are
written when the file's group ends.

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
fragment cases of `oracle/arkime7/mkfrags.py` and the raw UTF-8 DNS names of
`oracle/arkime7/mkdnsutf8.py`), while the default profile stays 100% vs the Arkime 6 goldens.

dev7's raw UTF-8 DNS labels: a label of printable ASCII or valid UTF-8 whose characters are all visible
(glib `g_unichar_type` not control, format except ZWNJ/ZWJ, unassigned, private use, surrogate, line or
paragraph separator) is kept as sent instead of `M-`/`^` escaped; a name with such a label is stored
`g_utf8_strdown`ed (not IDNA mapped) when `g_hostname_to_unicode` accepts it (IDNA dots, punycode
labels, nameprep's prohibited characters after NFKC), else with `bad-hostname`; plain DNS tags it
`dns:raw-utf8`, while mDNS and LLMNR (UTF-8 names by RFC) get neither tag. Decoded punycode and the
fallbacks of answer names and PTR/SRV/NS targets are lowercased too. The glib behaviour comes from
tables generated from the glib 2.88 that dev7 links (`scripts/gen-glib-unicode.c` ->
`src/parsers/util/glib_unicode.rs`: visibility, `g_utf8_strdown` incl. final sigma, nameprep).
`oracle/arkime7/pcap/{dns,mdns,llmnr}-utf8.pcap` (31 names each: raw, uppercase, mixed punycode,
invalid UTF-8, invisible and prohibited characters, IDNA dots, sigma, dotted I, Kelvin, DNS-SD instance
names; in queries, answers and CNAME/NS/MX/PTR/SRV/HTTPS rdata) match dev7 100%.

## JA4+ fingerprints (`ja4plus=true`)

Off by default. `ja4plus=true` adds what Arkime's closed `ja4plus` capture plugin adds: `tls.ja4s` (+`tls.ja4s_r`),
`cert.ja4x` (+`cert.ja4x_r`) on each certificate object, and `ssh.ja4ssh`; the `_r` raw forms need `ja4Raw=true`
as for `tls.ja4_r`. JA4S/JA4X/JA4SSH are under the FoxIO License 1.1 (non-commercial use incl. internal business use
that does not monetize them; commercial/hosted use needs a FoxIO OEM licence; see
https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE). Only enable it if your use is covered. Formats and the
differences from FoxIO's description: DEVIATIONS.md, "JA4+".
