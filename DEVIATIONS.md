# Deviations from Arkime (candidate improvements / intentional differences)

Output parity with Arkime is the default. Items below are places where ark-ingest behaves differently,
or where Arkime behaviour looks like a bug that we currently *match*.

## Intentional differences (no effect on the corpus goldens)
| Area | Arkime | ark-ingest |
|---|---|---|
| `caplen != len` | process exits unless `readTruncatedPackets` | packets are always read (decoded as far as captured bytes allow); counted in reader stats |
| Unknown magic / unsupported DLT | exits | warning, rest of that file skipped (unsupported DLT -> corrupt sessions if `saveUnknownPackets` has `corrupt`) |
| pcapng with several IDBs | error on mixed linktypes, last IDB's tsresol for all EPBs | per-interface linktype and tsresol (identical for single-IDB files) |
| Packet dedup (`enablePacketDedup`) | on by default, keyed by wall clock | not implemented (warning) |
| Document `_id` / `rootId` | random uuid, bulk `index` | ES mode: `idMode=deterministic` (default) `<suffix>-`+base64url(blake3(node, session key, first packet ts, input-file quick fingerprint + offset, segment))[..24], bulk `create` (409 = duplicate, counted); `idMode=arkime` = random like upstream. `--tests`: stable stand-in (only visible as `rootId`) |
| ES write failures | bulk dropped after `esMaxRetries`, files close update and stats "droppable" | es-sink retries forever (default); per-item 400s dead-lettered; exit code 4 if anything was dead-lettered; files create/update and fields bulk are synchronous and checked |
| Fields registration | `_bulk` of docs of loaded parsers whose db field is missing | same docs, from `src/arkime_fields.tsv` (Arkime's own field docs, so unported parsers' fields exist too) + registry fields not in it; parsers in `disableParsers` skipped by field group |
| `stats` doc in offline mode | plain POST (external version only for live capture) | always external version (bumps past tombstones on 409) |
| `dstats` | intervals 5, 60, 600 | `dstatsIntervals` (default `60;600`) |
| Files of a re-ingested pcap | new file number each run | same (file-level dedup is the ledger's job); session docs dedup by id |
| `--dryrun` | no file numbers, positions without markers | builds documents exactly like ES mode (local file numbers 1, 2, ...) and discards them |
| Array order of hash-backed fields | uthash/glib bucket order | insertion order (JSON arrays compare equal after sorting) |
| End-of-input flush order | hash bucket order | session creation order |
| Idle-thread extra timeout sweeps | depend on thread scheduling | exactly one `process_commands` per packet (deterministic) |
| `@timestamp` | wall clock | wall clock (unchanged) |

## Arkime behaviours matched for parity that look like bugs
* IPv4 session-id address ordering compares addresses as little-endian u32 (affects nothing visible except tie cases).
* `session->consumed[]` is a uint8 that wraps; classification re-runs only when `totalDatabytes == consumed`.
* TCP flag counters are uint16 and wrap; `packetLen` is `16 + pktlen` as uint16 (wraps for jumbo frames).
* MAC/OUI fields use the innermost ethernet header, but VLAN/ethertype are read from the outermost frame start.
* Re-decoded reassembled fragments keep tunnel/offset state from the first decode pass (we replicate by reusing `Meta`).
* `firstPacket` < 10 s is shifted by +10 s at save time (and permanently for later segments).
* Unregistered parsers still count towards the 31-parser limit.
* ESP sessions save only the first packet's position (`stopSaving=1`) and are tagged `truncated-pcap`.
* `arp.so` is disabled by default, so ARP becomes `unknown-ether` sessions.
* smb.c: SMB1 TREE_CONNECT_ANDX reads PasswordLength big-endian (`BSB_IMPORT_u16`); the field is little-endian.
* smb.c: a full 8 KiB reassembly buffer that makes no progress would loop forever in C; ark-ingest unregisters instead (unreachable in practice).
* krb5.c: the TCP parser handles one length-prefixed record per call, so a segment carrying two records loses the second;
  the UDP/TCP classifiers register a parser without checking `has_parser` (duplicate parsers, harmless because fields are GHASH).
* ldap.c: after an ExtendedResponse (op 24) the remaining buffer is handed to the other parsers *and* still parsed as LDAP.
* `arkime_field_define` extras (`category`, `aliases`) are viewer-only and not stored by the Rust registry.
* pana.c: the AVP padded length is a uint16 (`(avpLen + 3) & ~3`), so AVP lengths 65533..65535 skip 0 bytes and the
  AVP body is re-read as headers (matched).
* radius.c: the classifier registers the parser on every classify call (deduped in C by func/uw); ark-ingest checks `has_parser`.
* isakmp.c: CERT payloads go to the named function `tls_process_single_certificate` (registered by the tls group via
  `ParserInit::add_named_func`); without it IKE certificates produce no cert fields.
* camel.c: the TBCD digit buffer is 32 bytes incl. NUL; 32+ digit numbers overflow and are dropped (matched).
* tls.c: a ClientHello whose cipher list is cut short records cipher `0` (the failed `BSB_IMPORT_u16` leaves `c = 0`) in JA3/JA4.
* tls.c/dtls.c: an SNI extension shorter than its headers passes the length checks with `sni == 0 == remaining`, so an empty
  `http.host` value is added and JA4 gets `d`; QUIC/OpenVPN SNI also lands in `http.host` (the TLS host field), not `quic.host`.
* tls.c: JA3S/JA3 are only emitted when no export buffer overflowed (13000 bytes); JA4_r is dropped when longer than 4095 bytes.
* certs.c: `remainingDays` mixes int64/uint64 (unsigned division); certs are deduped on serial + issuer/subject only (alt names
  are ignored), and emitted in Arkime's 13-bucket object-hash order (`FieldObject::hash32`).
* certs.c `publicAlgorithm`/`curve` use OpenSSL `OBJ_txt2nid`+`OBJ_nid2sn`; ark-ingest has a table generated from OpenSSL 3.5
  `obj_mac.h` (SN, else LN) — an OID unknown to that table is `unknown` exactly like an OID unknown to OpenSSL.
* quic.c: `quic_2445_udp_parser` loops over frames but returns on the first one (ported as a single check).

## Not ported (no open-source provider)
* Named functions `tls_process_certificate_wInfo` (ja4plus: ja4x/ja4s), `ssh_counting200`, `dtls_process_server_hello` and the
  internal `cert.alt` rules field (`arkime_field_by_exp_add_internal`, needs the rules engine).
* adb.c: on port 5037, a client-server frame whose 4-byte length is not hex clears `isClientServer` but keeps the
  buffered bytes, which are then parsed as transport messages (usually dropped by the magic check).
* bacnet.c: object-name extraction scans byte-by-byte for anything that looks like a CharacterString tag, so a
  property value byte 0x38-0x3f/0x70-0x77 can produce a bogus `bacnet.objectName`.
* synchrophasor.c: the UDP parser unregisters on the first datagram that is shorter than 16 bytes or lacks the 0xAA sync.
* opcua.c: SenderCertificate parsing needs the certs parser to register "tls_process_single_certificate" via
  `add_named_func` (until then `cert` fields from OPN messages are missing).
* http.c: `magicMode` both/libmagic/libmagicnotext fall back to the built-in basic table (libmagic is not linked); `none` disables.
* http.c: header names are truncated to 39 bytes (`char header[40]`) before lookup/tagging; a header line without a colon is
  appended to the next header's name (http_parser only calls on_header_field again).
* http.c: `g_base64_decode_inplace` does not NUL terminate, so a Basic credential without ':' keeps trailing base64 text.
* http.c: Digest auth skips only 5 bytes of "digest" (`str += 5`); harmless because it then searches for "username".
* http.c: the final-save EOF flush runs both http_parsers with `http->which` left at the last direction parsed, so an
  EOF-terminated body's md5 may be attributed to the wrong side.
* http.c: X-Forwarded-For parts are passed to `inet_aton` unstripped, so "a, b" drops `b` (leading space).
* http2.c: HPACK is a Rust reimplementation of nghttp2's inflater (same error/stickiness semantics, header-by-header processing).
