# ark-ingest architecture (core engine)

ark-ingest re-implements Arkime capture's offline path (pcap -> `sessions3` documents) in Rust.
The Arkime C sources at `da152a668` are the spec; every module names the C file it ports.

## Module map

| Module | Arkime source | Role |
|---|---|---|
| `config.rs` | `config.c` | GKeyFile-style ini, `[default]` overridden by `[<node>]`; typed core settings, raw access for parsers |
| `reader.rs` | `reader-scheme.c` | Streaming classic pcap (all 4 magics) and pcapng readers, `.gz`/`.zst` input, exact record offsets |
| `packet.rs` | `arkime.h` | `Packet` (buffer + copyable `Meta`), `MProto` (session-owning protocols), `SesType` |
| `decode.rs` | `packet.c`, `mprotocol.c`, tunnel parsers | DLT dispatch, ethernet/vlan/802.2, IPv4 (+defrag)/IPv6, GRE, ERSPAN, VXLAN(-GPE), Geneve, GTP-U, MPLS, PPP/PPPoE, NSH, Cisco metadata, AH; corrupt-*/unknown-* enqueue |
| `session.rs` | `session.c`, `field.c` (add functions) | `Session`, session ids, TCP/SCTP state, the field-add API parsers use |
| `shard.rs` | `session.c`, `packet.c` (`arkime_packet_process`), `pq.c` | Session table + idle/closing/long-open queues, packet-time timeouts, mid-saves, priority-queue timers, mprotocol pre/process dispatch (udp, icmp, esp, arp, esis, isis, ospf, igmp, pim, lldp, xid, dhcp) |
| `tcp.rs` | `parsers/tcp.c` | Flags, handshake validation, out-of-order queue, in-order delivery to classifiers/parsers |
| `sctp.rs` | `parsers/sctp.c` | Chunks, TSN ordering, message reassembly |
| `field.rs` | `field.c` | Field registry (`define`, flags, types), per-session values |
| `corefields.rs` | `packet.c`, `session.c`, `parsers.c` | Fields owned by the core |
| `db.rs` | `db.c` | Document JSON builder (key order, groups, Cnt/-cnt, GEO/ASN/RIR, community_id, index name) |
| `geo.rs` | `db.c` | MaxMind country/city + ASN, RIR csv, OUI longest-prefix lookups |
| `json.rs` | `db.c` | `js0n` string escaping (latin-1 fallback for invalid UTF-8) |
| `parsers/` | `parsers.c` + parsers | Classifier/parser framework and protocol parsers |
| `engine.rs` | `main.c` | Wiring: reader -> decoder -> dispatcher -> shard(s) -> `DocSink`; shard threads; admission control; global init |
| `writer.rs` | `writer-simple.c`, `writer-inplace.c` | PCAP storage: `Storage` (the shard's `PcapWriter`) decides per input file in place vs rewrite (`pcapWriteMethod` inplace/rewrite/auto) and writes Arkime writer-simple files through `crates/arkime-pcap` |
| `dedup.rs` | `dedup.c` | Packet dedup (`enablePacketDedup`, off by default): same MD5 key, slot ring and bucket capacity as Arkime, clock = highest packet time seen; called from the decoder's TCP/UDP branches (`Rc::DuplicateDropped`), window checkpointed in `DecoderState` |
| `mem.rs` | `db.c` (maxMemPercentage) | Tracking allocator, subsystem tags, RSS/cgroup limit, budget and pressure levels |
| `spill.rs` | - | Session codec (postcard), parser/object type registry, per-shard spill file |
| `fieldops.rs` | `field.c` 1639-1966 | Field ops (`FieldExpr=value`), pseudo-fields `_dontSaveSPI` ... `_maxPackets`, int ops `=N`/`<N`/`>N`/`min`/`max`, `[custom-fields-remap]`, internal rule fields (`ip.src`, `port.dst`, `tcpflags.*`, `<f>.cnt`, parser-registered `cert.alt`/`dns.host`...), `_dropBy*` drop hash |
| `rules.rs` | `rules.c` | Rules YAML (libyaml event API via unsafe-libyaml), all `when` types + `everyPacket`, fieldSet index, `dontSaveBPFs`/`minPacketsSaveBPFs` |
| `bpf.rs` | `rules.c` (pcap_compile/bpf_filter) | libpcap's compiler loaded with `dlopen` only when a BPF is configured; classic-BPF interpreter in Rust |
| `ipconf.rs`, `iptrie.rs` | `config.c`, `db.c`, `packet.c`, `patricia.c` | `[override-ips]` (geo/asn/rir/tags/ops at save), `[packet-drop-ips]` (decoder discard `ip_dropped`), extraOps (`--op`), prefix tables |
| `wise.rs` | `plugins/wise.c` | WISE v2 client: bootstrap, batching, cache, runtime fields, lossless retry/hold |
| `esout.rs` | `db.c`, `writer-inplace.c` | ES mode: template check, fields load/register (`arkime_fields.tsv`), sequence, in-place files docs, session sink (`crates/es-sink`), stats/dstats thread; dry-run sink |

Modes (`main.rs`): `--tests` (Arkime test JSON), `--dryrun` (ES documents built and discarded), default ES.
In ES/dry-run modes `Shard::writer` (`PcapWriter`) adds `-fileNum` markers/`fileId` and creates the files doc
at an input file's first written packet; `Shard::doc_ctx` makes ids (`idMode`) and counts saved docs.

PCAP storage (`writer.rs`, PLAN §4.13): `Shard` calls `PcapWriter::write(&packet)` for every packet it records
and pushes the returned `(fileNum, pos)` into `packetPos`/`fileId`. In place, `pos` is the input record offset and
the files doc names the input. Rewrite (`pcapWriteMethod=rewrite`, or `auto` for pcapng, `.gz`/`.zst` inputs and
from the first record with caplen > 65535 on) copies the packet into `<pcapDir>/<node>/<node>-YYMMDD-<num>.pcap.zst`
(`.pcap.gz`, `.pcap`, `.arkime` when encrypted): one output per (input file, linktype), file numbers from
`fn-<node>`, files doc (locked=0, compression, uncompressedBits, encryption fields) created with refresh before
any session references it. Every shard gets a clone of the same `Storage` (`WriterFactory`; shared state behind a
mutex); the dispatcher's `file_num` call numbers in-place inputs only. `main` calls `Engine::sync` (barrier: all
shard threads have processed the input's packets) and then `Storage::finish_input` after each input: zstd/gzip end -> flush ->
fsync(file, dir) -> files close `_update`; only then does the input count as done. A crash leaves a files doc
without `finishTimestamp`/`packets` (detectable partial file; the re-ingest allocates fresh numbers).
Records with caplen > 65535 (read only when storage may rewrite, `Engine::keep_oversize`) are stored cut to
65535 and the session is tagged `pcap-truncated-for-viewer`.
Compressed/encrypted bytes go into `pcapWriteSize` buffers that a single disk thread writes (`DiskQueue`, a
`sync_channel(simpleMaxQ)`: a full queue blocks the writing shard — back-pressure where writer-simple drops
packets); close queues the tail plus a sync job (fsync file + dir) and waits for it. Output directory per new
file: `pcapDir` entries by `pcapDirAlgorithm` (round-robin rotating after the pick, or most free
percent/bytes, like db.c). `simpleEncoding=xor-2048` (256 byte DEK, xor by file offset) and `simpleShortHeader`
(magic a1b2c3d5, 6 byte records; a packet whose time doesn't fit the 12 bit seconds field rotates the file) are
in `crates/arkime-pcap`. `localPcapIndex` (rewrite mode only): `Storage::packet_pos_hook` is installed in
`DocCtx`; `save_session` passes the raw positions through it, which appends one varint run per file to
`<first pcapDir>/<node>-<num>.index` and stores `[-num, offset, len]` triples (dry run: offsets only).

Data flow: `PcapReader::next_record` -> `Decoder::batch` (may hold fragments) -> `Engine::packet` (dispatcher:
sequence number, file-number reservation, stream clock) -> `Shard::on_packet` (timeouts, then
`process_packet`) -> documents -> `DocSink` (always on the calling thread).

## Threading (`engine.rs`, `shard.rs`; PLAN §4.4)

```
 main thread: reader -> decoder (frag table) -> dispatcher ---- Vec<Msg> batches (bounded) ---> shard thread k
                    ^                                                                          (sessions, TCP,
                    +---------------- Vec<Doc> batches (bounded) <------------------------------  parsers, docs)
```

* `packetThreads=N` session shards. `N == 1`: the shard runs inline on the main thread (no channels).
  `N > 1`: one thread per shard; a packet goes to shard `fp[1] % N` where `fp` is the 128-bit fixed-seed
  session fingerprint (`session::session_fp`), so a flow always lands in the same shard.
* The dispatcher numbers packets (`Packet::seq`); a session's `created` = seq of its first packet, which
  fixes the flush order and the `--tests` id stand-in independently of N. File numbers (files docs) are
  reserved by the dispatcher at a file's first dispatched packet, so they are assigned in stream order.
* Stream clock: Arkime times out sessions against `lastPacketSecs` of *its own* packet thread, so an idle
  thread never expires anything (output depends on thread count and scheduling). Here the dispatcher
  owns the clock (second of the last packet, like Arkime it may go back) and broadcasts every change
  (`Msg::Tick`) to all shards in stream order, so each shard runs exactly the timeout sweeps a single
  thread would.
* `timeoutMode`: `arkime` = Arkime's per-packet sweep caps (10 per idle/closing queue, 50 mid-saves,
  10 timers) and `maxStreams` per shard; reproduces the goldens but the caps are global-order dependent, so
  only deterministic with one shard. `exact` = uncapped sweeps against the broadcast clock: identical
  documents for any N (verified 1/2/4 shards on the corpus and the bench files). `auto` (default) =
  `arkime` for one shard, `exact` for several. See DEVIATIONS.md for where the two differ.
  `arkime-strict` = Arkime's single packet thread with any N (`src/engine/strict.rs`): the dispatcher
  keeps the global idle/closing/long-open/timer queues, shards log every queue change of a packet
  (`QEv`: create/free, list push/remove, save_time, last_sec, timer set/del) and return it with the
  packet's sequence number (`Out::Acks`, once per batch). The dispatcher replays the events in packet
  order and, once every packet before t is replayed, runs the capped sweep "before packet t" (clock =
  packet t-1's second, `pq_run` at packet t's second, `maxStreams` undivided) on its copy and sends the
  decisions (`Msg::Cmd(SweepCmd)`: save / mid-save / timer fire) to the owning shards. The replay may
  lag; before forwarding a packet of session X it checks whether any pending sweep could act on X (X's
  idle, closing, mid-save or timer deadline, also via its in-flight packets, below the largest pending
  clock, or X's queue possibly over `maxStreams`) and only then waits for the shards (barrier). A
  command thus always reaches X's shard before X's next packet. Checkpoints export the global queue
  ranks (records with `shard=0`), so a strict checkpoint restores into one shard or any N.
* Documents are produced in the shards; with N > 1 their interleaving differs, the multiset does not
  (`scripts/rawcmp.py A B --sorted`).
* Python parsers force `packetThreads=1` (pythonMode=single).

## Memory model (`mem.rs`, `shard.rs`, `spill.rs`; PLAN §4.6)

**Accounting.** The binary installs `mem::Tracking` as global allocator: live bytes per subsystem tag
(thread-local tag: reader, session, spill, output, other; batched per thread). The Python heap is added
through `mem::set_external_heap`. `mem::Budget` = `memoryBudget` (bytes, `512M`, `2G`, or `NN%`; default 80%
of the cgroup `memory.max`, else of host RAM). "Used" = counted live bytes (Rust heap + Python heap + the
non-heap resident baseline measured when the budget is installed), or — when the anonymous RSS (sampled every
10 ms, `/proc/self/statm` resident - shared, extrapolated by the heap delta) exceeds that by more than
`memoryRssMargin` × budget (default 0.15; allocator fragmentation) — RSS minus that margin. Counted bytes drop
as soon as sessions are spilled, so spilling stops at the target instead of chasing an RSS that glibc returns
slowly (the previous RSS-only rule made mixed.pcap at a 50% cgroup limit spill/restore 556k times, 7-8x
slower); the RSS term keeps the process under the cgroup limit (80% + 15% of 80% = 92%) and triggers
`malloc_trim` after spilling. Pressure levels: < 70% normal,
70-90% spill, 90-100% block admission, > 100% hard. `--mem-report` prints the numbers (and per-session
heap/RSS at end of input).

**Compact sessions.** A session is a 88-byte always-resident `Slot` (fingerprint, idle/tcp/resident queue
links, last-packet second, save time, creation key, body pointer or spill ref, flags) plus a boxed `Session`
body (~490 B). The table is a `hashbrown::HashTable<u32>` of slot indices keyed by the fingerprint; slots
live in 4096-entry chunks (no large reallocations). Fields are a sorted, exactly sized `Box<[FieldRc]>`
with one entry per field that has values (no array sized by the number of defined fields). `FieldRc` is a
copy-on-write `Arc<Field>`: single values of fields flagged `flags::INTERN` (MACs, OUIs, TTL, DSCP, VLAN,
protocol, tags, ...) are shared through a per-thread interner, so a typical one-packet session stores six
8-byte pointers for its fields. Packet positions are zigzag-varint deltas (`PosBuf`, 22 bytes inline).
TCP out-of-order queues and SCTP state cost one pointer until used. GeoIP databases are memory-mapped
(reclaimable page cache, not heap). Result on scan.pcap: 3390 -> 605 heap bytes per open session.

**Spill (T1).** Each shard keeps resident sessions in an LRU list. Under pressure (checked every 64
packets and while idle) it serialises the least recently used bodies (`spill::encode`: postcard, then zstd
level `spillCompressLevel`=1 when smaller) into its own spill file in `spillDir` (default `/var/tmp`; must be
disk, not tmpfs), leaving only the slot; records are batched into 256 KiB writes (reads of a record still
in the batch are served from it). Any access (packet, timer, mid-save, save, end-of-input flush)
restores the body first (`Shard::ensure`), so spilling never changes output. The file is unlinked at
creation; dead records are punched out per 1 MiB region and the file is truncated whenever it holds no
live record; written ranges are written back and dropped from the page cache every 4 MiB (dirty page cache
is charged to the cgroup). A write error (disk full) keeps the session in RAM and backs off; pressure then
blocks admission; nothing is dropped. `--spill-force` spills every session after each of its packets (test).

**Admission.** At >= 90% the dispatcher stops reading while shards spill. When nothing spillable is left
(everything spilled or unspillable) it admits anyway after a warning instead of deadlocking (`stuckSeconds`
also bounds a stall), so the process never aborts on its own.

**Unspillable state.** A session holding a parser state or OBJECT value of an unregistered type, Python
state that pickle refuses (`Session::ext` attributes and Python parsers are pickled through
`spill::register_ext` / `register_parser`), an outstanding Python `incref`, or a WISE lookup in flight stays in RAM; counted as `unspillable`,
`unspillable_bytes` (estimate) and `unspillable_total` (sessions ever pinned) in `--mem-report`.

### Spillable parser state (what parser authors must do)

A session is spilled only if every `Box<dyn Parser>` it holds and every OBJECT field value is of a
registered type; anything else keeps the session in RAM (correct, but counted). To make a parser spillable:

1. `#[derive(serde::Serialize, serde::Deserialize)]` on the state struct and every type it contains
   (`ParserBuf`, `HttpParser`, `hpack::Inflater`, `B64State`, `FieldId` already derive it).
2. Register it once in `init`: `crate::spill::register_parser::<MyState>();` (OBJECT values:
   `crate::spill::register_object::<MyObj>();`). Lookup is by `TypeId`: every concrete type that is boxed
   (TCP/UDP variants, versions) needs its own call.
3. Fields serde cannot derive: `&'static str` from a fixed set -> declare as `crate::spill::with::StaticStr`
   with `#[serde(with = "crate::spill::with::static_str")]` (`opt_static_str`, `opt_static_str2` for
   options/pairs; the alias is required or derive borrows the field). RustCrypto hashers:
   `#[serde(with = "crate::spill::with::hash2")]` / `opt_hash2`. Arrays > 32: Vec or a `with` module.
   fn pointers / closures / trait objects: store an enum or index, or leave the type unregistered.
4. State must be plain data (config in `OnceLock` statics, not per session; no `HashMap` whose order
   reaches the output).
5. Check: `scripts/parity.sh`, `scripts/corpus-run.sh out/sf --spill-force --mem-report`,
   `scripts/rawcmp.py out/parity out/sf` (0 differ) and `unspillable_total=` in `out/sf/*.log`.

`spill::encode` destructures `Session` exhaustively: adding a field to `Session` does not compile until the
codec handles it.

## Parser API (`src/parsers/mod.rs`)

A parser is one file `src/parsers/<name>.rs` with `pub fn init(c: &mut ParserInit)`, registered by adding
**one line** (`<name>,`) to the `register_parsers!` list at the bottom of `parsers/mod.rs` (keep it
alphabetical; init order = Arkime's alphabetical .so load order, which fixes classifier order).
`disableParsers=<name>.so` in the ini disables it.

`init` may:
* define fields: `c.fields.define(group, kind, expression, friendly, db, help, FieldType::StrHash, flags::CNT)`
  -> `FieldId` (store ids in a `static OnceLock`); `FieldId::NONE` for FAKE fields.
* register classifiers (all receive `(session, first payload of the direction, which, uw)`):
  `c.tcp(name, uw, offset, bytes, f)`, `c.udp(..)`, `c.sctp(..)`, `c.both(..)` (tcp+udp),
  `c.port(name, uw, port, PORT_TCP_DST|PORT_UDP|..., f)`, `c.sctp_protocol(name, uw, ppid, f)`.
  Byte patterns go to the same 0/1/2-byte tables as Arkime; UDP byte classifiers are skipped on port 53.
* allocate packet-time timers: `let pq = c.pq_alloc(seconds, cb)`; sessions arm them with `s.pq_upsert(pq, uw)`.
* register sub-parsers: `c.register_sub("http", b"/wsman", add_protocol_sub, "winrm")`; look them up with `parsers::subs("http")`.

At classification time a parser attaches per-session state:
`s.register_parser("name", Box::new(MyState { .. }))` (max 31 per session; `s.has_parser("name")` to avoid duplicates).
The state implements:

```rust
pub trait Parser: Send {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc; // Continue | Consumed(n) | Unregister
    fn save(&mut self, s: &mut Session, final_: bool) {}   // before every (mid-)save
    fn free(&mut self, s: &mut Session) {}                  // unregister / session end
}
```

`ParserRc` mirrors the C int: `Continue` == 0, `Consumed(n)` == n (later parsers are skipped when n >= len,
and the per-direction `consumed` byte counter wraps like Arkime's uint8), `Unregister` == -1.
TCP data arrives in sequence order; UDP per datagram; SCTP per reassembled message with `which` = direction.

Session API used by parsers (all mirror `field.c`): `add_string`, `add_string_utf8` (marks STR_HASH value utf8),
`add_str`, `add_string_lower/upper`, `add_int`, `add_float`, `add_ip4`, `add_ip6`, `add_ip_str`,
`add_mac_oui`, `add_object` (OBJECT fields: implement `field::FieldObject { key(), save(out) }`),
`add_tag`, `add_protocol`, `has_protocol`, `rm_protocol`, `field_count`, `mark_for_close`, `mid_save = true`.
Field storage helpers: `field(id)`, `field_mut(id)` (copy-on-write), `clear_field(id)` (`arkime_field_free_one`),
`s.fields.get(pos)/get_mut(pos)/remove(pos)`; do not keep `&Field` across adds. Low-cardinality fields may set
`flags::INTERN` (values shared between sessions).
Session facts: `port1/port2`, `addr1/addr2` (v4-mapped), `ip_protocol`, `first_packet/last_packet`, `databytes`.

Helpers: `ParserBuf` (= `arkime_parser_buf`: `add/del/skip`, default 1 KiB -> 8 KiB), `memstr` (= `arkime_memstr`),
`g_strstr_len` (stops at NUL like glib). Arkime helpers not yet ported (ASN.1 BER, NTLM decode, magic sniffing)
belong in `parsers/util_*.rs` when the first parser needs them; NTLM fields are already defined in `corefields.rs`.

### Worked example (BGP, `src/parsers/bgp.rs`)

```rust
static ST: OnceLock<(FieldId, PqId)> = OnceLock::new();
struct Bgp;
impl Parser for Bgp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        if d.len() < 19 || d[..16] != [0xff; 16] { return ParserRc::Continue; }
        let blen = ((d[16] as usize) << 8) | d[17] as usize;
        if !(19..=4096).contains(&blen) || blen > d.len() { return ParserRc::Unregister; }
        let (typ, pq) = *ST.get().unwrap();
        if (1..5).contains(&d[18]) { s.add_str(typ, ["", "OPEN", "UPDATE", "NOTIFICATION", "KEEPALIVE"][d[18] as usize]); }
        s.pq_upsert(pq, 0);           // mid-save the session 10s of packet time later
        ParserRc::Continue
    }
}
fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 19 || d[..16] != [0xff; 16] { return; }
    s.add_protocol("bgp");
    s.register_parser("bgp", Box::new(Bgp));
}
fn pq_cb(s: &mut Session, _uw: u64) { s.mid_save = true; }
pub fn init(c: &mut ParserInit) {
    c.port("bgp", "", 179, PORT_TCP_DST, classify);
    let pq = c.pq_alloc(10, pq_cb);
    let typ = c.fields.define("bgp", "uptermfield", "bgp.type", "Type", "bgp.type", "BGP Type field", FieldType::StrGHash, 0);
    let _ = ST.set((typ, pq));
}
```

### How to add a parser
1. Read `arkime/capture/parsers/<name>.c`; port it to `src/parsers/<name>.rs` (same field definitions:
   group, kind, expression, db, type, flags — flags and type decide JSON output).
2. Add `<name>,` to `register_parsers!`.
3. `cargo build --release -j2 && scripts/parity.sh --show 10 --only <pcap names>`; iterate until the parser's
   group (and protocol/tags) match. Remove the group from `scripts/core-ignore.txt` when it is 100%.

## Python host (`src/python/`, feature `python`)

`engine::init_globals` calls `python::init` (starts CPython when `disablePython=false`), loads `.py` files from
`parsersDir` after the Rust parsers and from `plugins=` after `[custom-fields]`, with the in-progress `ParserInit`
so `field_define` and classifier registration go to the normal registry/tables (classifier `uw` = callback index).
Engine hooks (all optional, absent = zero cost): `parsers::SessionHooks` (pre_save / save / hold for `incref` /
free) called from `shard.rs`/`db.rs`, and `decode::PacketHooks` (ethertype / IP protocol overrides). Per-session
Python state lives in `Session::ext`. `alloc.rs` counts the Python heap.
Modes: `single` (one interpreter, one shard), `per-shard` (a sub-interpreter with its own GIL per shard thread),
`free-threaded` (one interpreter without GIL on a `Py_GIL_DISABLED` build, callbacks of all shards
concurrent). Handles given to Python resolve through a thread-local context (`CTX`): only the thread whose
callback owns the pointer behind a handle can use it; held (`incref`) sessions are in a global map and are
released on the thread (per-shard: interpreter slot) that held them.

## Running parity

```
cargo build --release -j2
scripts/parity.sh                                            # all 198 pcaps, overall numbers
scripts/parity.sh --ignore $(cat scripts/core-ignore.txt)    # core-only score
scripts/parity.sh --show 10 --only aerospike,dns-tcp         # per-file diffs
```
Outputs go to `out/parity/<name>.raw` and `out/parity-summary.json`.
`compare.py` matches sessions by identity and breaks ties by first `packetPos` (Arkime's flush order is hash order).

## Rules, field ops, WISE (Phase 8)

Hooks (all no-ops unless configured, so default output is unchanged):
* `Shard::process_packet`: `_dropBy*` drop hash (TCP, before the session lookup), `extraTags`/`class:<nodeClass>`/extraOps +
  `rules::session_create` on new sessions, sessionSetup rules (first packet per direction while `stopSaving` is unset),
  everyPacket rules.
* `Session::add_*`: fieldSet rules for fields used by fieldSet rules (`rules::field_set_enabled`); parsers report
  values of their internal fields with `rules::internal_set` (certs `cert.alt`, dns `dns.host` ...; register them with
  `fieldops::add_internal(exp, getter)` and `FieldObject::as_any` for the getter).
* `parsers::classify_*`: afterClassify rules. `db::save_session`: override-ips lookups (tags/ops) during GEO lookups.
* Saves: `parsers_save` -> Python pre_save -> WISE `pre_save` (lookups; cached answers applied immediately) ->
  beforeMiddleSave/beforeFinalSave rules -> document.

Outstanding-query holds: a final save with WISE lookups outstanding (`Session::wise_outstanding`) is *parked*: the
session is detached from the table/queues, TCP buffers freed; only the document state (fields, parsers until their
free) waits. When the last answer arrives it goes through the Python hold (`SessionHooks::hold`), then
`finish_save` (beforeFinalSave rules, document, parser free). Mid-save lookups are tracked by token in `wise_live`
and land in the next segment (like Arkime). Results are polled once per packet (`process_commands`); the 1 s batch
timer is driven from there; `wiseMaxParked` (default 100000) parked documents block the packet loop (back-pressure);
end of input waits for all answers.

WISE requests run on `wiseMaxConns` worker threads (ureq); a failing request (connect error, non-200, malformed reply)
is retried with exponential backoff (100 ms .. 5 s) until `wiseMaxHold` seconds (default 600) since it was created,
then its waiters get `wise-failed`. Field definitions in replies create fields at runtime: the registry is
copy-on-write (`field::define_runtime`; old snapshots are never freed, so `&'static` references stay valid, and
stay reachable in `field::RETIRED`); ES mode registers them in `<prefix>fields` through `field::on_new_field`.

Parity tooling: `oracle/rules/gen.sh golden|ours` (upstream `--tests` with `oracle/rules/rules.ini.in`),
`oracle/wise/run-wise.sh start` (stock wiseService.js with file sources in `oracle/wise/data`),
`oracle/wise/gen.sh golden|golden-base|ours` (upstream needs ES mode: capture `--tests` implies dryRun, which
disables wise.so), `oracle/delta.py` (compares the *feature delta* per session, independent of base differences),
`oracle/wise/robustness-test.sh` (outage + slow/flaky server).

## Lease worker (`src/worker/`, `ark-ingest worker`; PLAN §4.3, §4.6.4, §4.8, §4.10)

```
 main thread: lease loop ── POST /v1/lease (capacity = --streams - active) ──▶ coordinator
      │ one thread per lease                         ▲ heartbeat every min(10 s, ttl/6) {gen[, checkpoint_ref]}
      ▼                                              │ 409 => fenced: stop writing, drop the lease
 stream::run_lease: restore checkpoint ─▶ for each overlap group: Merge (k-way by ts) ─▶ Engine ─▶ WSink ─▶ es-sink
                                          periodic progress checkpoint (checkpointEvery s / checkpointEveryBytes)
                    end of batch: hold (batch checkpoint, state waiting) | finalize (close all, finalized)
                    wait until every doc is acked ─▶ POST complete {files[accounting, blake3_full, file num], checkpoint_ref}
```

* **Modules**: `coord.rs` (lease API client, retries transport/5xx, 409 = stale), `input.rs` (readers that hash
  the raw bytes for `blake3_full`, k-way merge by (timestamp, input order) with exact-duplicate detection
  across inputs = `duplicate_overlap`), `ckptfile.rs` (checkpoint files), `stream.rs` (one lease),
  `metrics.rs` (`/metrics`, `arkworker_*`), `mod.rs` (CLI, lease loop, SIGTERM).
* **Per lease** a fresh `Engine` with the lease's node (`[<node>]` section: `prefix=<es_prefix>`,
  `autoGenerateId=false`, grouped index mode when the lease names a group), `idMode=deterministic`, bulk
  `create` (`index` for re-parse leases), its own `EsClient` (stats/dstats thread per node). Global state
  (fields, parsers, geo, WISE, rules, Python, memory budget) is initialised once per process.
* **File numbers** are allocated before a file is read: the lease's `arkime_file_num`, else a new
  `fn-<node>` sequence number recorded at once with `POST /v1/lease/{stream}/filenum` (first one wins),
  so a replay after a crash reuses it; the files doc is created with `_create` (kept on replay) at the
  file's first packet and updated at its end.
* **Checkpoint contents** (`EngineState` + `WState` + session parts): dispatcher sequence/clock, totals,
  decoder fragment table and counters, per input file provenance, every shard's scalars (counters,
  clock) and open sessions (`spill::encode` bodies + slot bookkeeping: idle/closing/long-open queue
  positions, timer entries), the files table, draft ids, max packet time, and — for progress checkpoints —
  per leased file the records consumed / done + its `complete` result, the partially read group's
  accounting start and merge dedup state. Shards export on their own threads (`Msg::Call`) into
  `<ref>.p<k>` parts; restore routes each session by its fingerprint, so the shard count may change
  (queue order is kept per old shard; `maxStreams` is per shard, so changing the shard count with
  `maxStreams` binding changes output regardless of checkpoints; `timeoutMode=arkime-strict` exports the
  dispatcher's global order instead). Outstanding WISE answers are waited for
  before an export; sessions that cannot be serialised (Python state) are saved at the checkpoint.
* **Resume**: a progress checkpoint is used only when its files are whole overlap groups at the head of the
  new lease (else its `base_ref`, the batch checkpoint the interrupted lease started from). Done files
  are reported from the stored results without reading; the partial group re-reads its inputs from the
  start, skipping the recorded number of records (works for gz/zst/pcapng; the hash covers the whole file).
* **Accounting** per file (per group for overlap groups) from counter snapshots taken at barriers
  (`Engine::sync`): `packets_read = packets_in_sessions + Σ discards` holds by construction
  (fragments held for reassembly across a file boundary are `ip_fragments_held`, ±).
* **Late files** (`late` in the lease): `lateFilePolicy=separate` runs the group on a mini-stream engine
  with tag `late-data`, closed at the end of the group; `reparse-window` hands the files back (`queued`)
  and asks `POST /v1/reparse` for their window after the complete. **Re-parse leases** delete the node's
  documents overlapping the job window (`_delete_by_query`) before the first batch and write with `index`.
* **File boundary**: `fileBoundaryPolicy=hold` (default) keeps sessions open in the checkpoint; `midsave`
  mid-saves every open session at the end of each batch. `drafts=true`: at the end of each batch every
  session whose first packet is `draftAfter` seconds (packet time) before the stream clock gets a draft
  document (tag `ingest-draft`, `index` op, `_id` of its next save); the final save overwrites it, or
  deletes it after the final doc is acked when the index changed. Draft ids are kept in the checkpoint.
* **Hash partitions** (PLAN §4.4 last bullet): for a stream with interface policy `partitions: K` (or
  automatically when the batch's bytes per hour of packet time exceed `leases.partitionBytesPerHour`) the
  coordinator turns the batch into K partition leases (`stream_partitions`; the stream row holds the batch with
  owner `~partitioned`). Partition i reads every file of the batch and decodes every packet (the stream clock
  and the fragment table are the same in every partition) but dispatches only packets whose session
  fingerprint has `fp[0] % K == i` (`Engine::partition`, `hashPartition=i/k` for the CLI); shards inside a
  partition use `fp[1]`. Timeouts use `timeoutMode=exact` (forced), so the union of the partitions equals the
  unpartitioned exact output (`maxStreams` is a per-shard cap and must not bind). Each partition has its own
  checkpoint chain (`<stream>/p<i>of<K>/`); a stream checkpoint taken unpartitioned is split on import by the
  same hash, K stays fixed while sessions are held (until finalized). Accounting: partition 0 accounts packets
  without session (decode discards, fragments) and the others' sessions as `other_partition`, the other
  partitions everything but their sessions; the last `complete` merges the K results in the coordinator
  (packets_read once, sessions/discards/docs summed, `other_partition` dropped, rewritten outputs
  concatenated) and commits the batch in one transaction. In-place files docs: one per input (number shared
  through `filenum`), closed by partition 0, session counters summed by the coordinator, recorded with the batch commit
  (`files_counters`) and applied afterwards by the coordinator or a worker until acknowledged; stats/dstats are written
  by partition 0 only; partition 0 asks for re-parse windows.
* **Rewritten outputs and crashes**: outputs are keyed per (input, linktype, shard, rotation) and every
  output's number is recorded with the coordinator under that key (`filenum` with `key`, `file_nums`) before the
  file is created, so a replay reuses names and numbers. Progress checkpoints are also taken while rewriting:
  `Storage::snapshot` flushes and fsyncs each open output and records its durable prefix (complete zstd/gzip blocks,
  or every byte uncompressed) plus the uncompressed bytes of the open block; `restore` truncates the file to the
  prefix and replays the block with the same write calls, so the continuation is byte-identical (aes-256-ctr:
  the DEK is unwrapped with the KEK and the counter re-seeked; gzip: the file is one gzip stream with a
  `Z_FULL_FLUSH` per block, after which deflate output depends only on later input, so a raw deflater with the
  same parameters continues it from the checkpointed CRC-32 and writes the gzip trailer itself). With several shards each shard writes its own output files, so positions do not
  depend on thread interleaving (a mid-file resume needs the same `packetThreads`). At lease start every output
  number recorded for the lease's files (its partition) whose files doc has no `finishTimestamp` and that the
  restored checkpoint does not continue is removed with its pcap file; the replay recreates it. Other writer modes: xor-2048 and
  short-header outputs resume the same way (xor keyed by offset); `localPcapIndex` index files are
  append-only and never truncated or removed (entries written for documents of the interrupted attempt stay
  valid because the replay rewrites identical bytes; replayed documents only append unused entries); with
  several `pcapDir` entries a recreated output may land in another directory (the files doc names it).
* **SIGTERM / budget**: input stops at the next 4096-packet tick, a progress checkpoint is written, docs
  are acked and the lease is released (`shutdown` / `budget_exhausted`, the latter once per stream and
  process, when the engine had to admit input over budget because nothing was spillable).
