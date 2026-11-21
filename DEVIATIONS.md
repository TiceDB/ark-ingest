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

## Python host (`src/python`, API 608)
Parity: `oracle/python/run.sh compare` (upstream capture with `disablePython=false` on Arkime's own
`tests/plugins/python*.py` + our parsers in `oracle/python/plugins`) — 28/28 files identical.

| Area | Arkime | ark-ingest |
|---|---|---|
| Interpreters | one sub-interpreter per packet thread and per reader thread, every script run in each | `pythonMode=single`: one interpreter, scripts run once (module globals shared by packet and session callbacks) |
| Callback registry key | `"<name>:<__name__>"`: a second registration with the same key (e.g. a loop registering one function on several patterns, or two scripts both naming their hook `pre_save`) is silently dropped and the first registration calls the newest function | keyed by registration (every call registers); `pythonCallbackNameKeys=true` restores Arkime's behaviour (covered by the `*-namekeys` parity cases) |
| Handles | raw pointers as ints; any int is dereferenced | opaque ids validated on every call: sessions while one of their callbacks runs or while held by `incref`, parser-buf/packet/batch handles during their callback; anything else raises `ValueError("Invalid Arkime handle")` |
| memoryviews | point into packet memory; a kept view reads freed memory later | view of a private copy, `release()`d after the callback (a kept view raises `ValueError`) |
| `run_ethernet_cb`/`run_ip_cb` data | any buffer | must be (a slice of) the memoryview of the running packet callback, else `ValueError` |
| Unknown field expression (`field_get`, `add_*`, `get`) | process exits (`expr ... wasn't defined`) | -1 / False / None with a one-time warning |
| `arkime_session.get(s, int)` | TypeError (field must be str) | accepted (stub documents `int | str`) |
| Callback exceptions | `PyErr_Print` to stderr (corrupts `--tests` output) | logged to stdout with script name and traceback, rate limited (first 10 per script+callback kind, then powers of 2), counted in the final `python:` stats line |
| Registration after start up (classifiers, save hooks, packet callbacks) | allowed from packet threads (racy) | ignored with a warning |
| `incref` without `decref` (e.g. hook raised in between) | session never saved, capture never exits | held sessions are saved at end of input with a warning |
| `decref` without `incref` | uint16 wraps, session never saved | ignored with a warning |
| Parser return < -1 | added to the uint8 `consumed` counter | treated as 0 |
| Packet callback returning an out-of-range PacketRC | out-of-bounds stats write | treated as CORRUPT with a warning; `DONT_PROCESS_OR_FREE` == `DONT_PROCESS` |
| Getter fields of other parsers (`dns.host`, `cert.alt`, ...) | supported | not yet (core getters `ip.*`, `port.*`, `tcpflags.*`, `tcp.synSet`, `packets.*`, `databytes.*`, `communityId`, `dst.ip:port` are) |
| `arkime_packet.get` `readerPos`, `writerFileNum`, `writerFilePos`, `copied` | reader index / writer state | 0 |
| `.py` in `parsersDir` | loaded interleaved with `.so` files | loaded after the Rust parsers (sorted), plugins after `[custom-fields]` like Arkime |
