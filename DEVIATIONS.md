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
| Document `_id` / `rootId` | random uuid | deterministic hash of session id + first packet (only visible as `rootId`) |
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
* http.c: `magicMode` both/libmagic/libmagicnotext fall back to the built-in basic table (libmagic is not linked); `none` disables.
* http.c: header names are truncated to 39 bytes (`char header[40]`) before lookup/tagging; a header line without a colon is
  appended to the next header's name (http_parser only calls on_header_field again).
* http.c: `g_base64_decode_inplace` does not NUL terminate, so a Basic credential without ':' keeps trailing base64 text.
* http.c: Digest auth skips only 5 bytes of "digest" (`str += 5`); harmless because it then searches for "username".
* http.c: the final-save EOF flush runs both http_parsers with `http->which` left at the last direction parsed, so an
  EOF-terminated body's md5 may be attributed to the wrong side.
* http.c: X-Forwarded-For parts are passed to `inet_aton` unstripped, so "a, b" drops `b` (leading space).
* http2.c: HPACK is a Rust reimplementation of nghttp2's inflater (same error/stickiness semantics, header-by-header processing).
