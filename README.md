# ark-ingest

Arkime-compatible, lossless pcap and flow ingestion in Rust. ark-ingest reads pcap/pcapng (also `.gz`/`.zst`)
and NetFlow/IPFIX/sFlow/nfcapd, and writes the same Elasticsearch documents (sessions3, files, fields, sequence,
stats, dstats; schema 86) as Arkime `capture`, so the stock Arkime viewer, WISE and Parliament work unchanged.
On top of parity it adds a fixed memory budget with spill to disk, deterministic document ids (re-ingest =
duplicates, not new docs), an explicit packet accounting where nothing is dropped silently, and a coordinator +
lease-worker model for many interfaces on Kubernetes.

The reference ("oracle") is upstream Arkime capture at commit da152a668.

## Headline results

Parity with upstream `capture --tests` (`scripts/all-oracles.sh`, all identical):

| suite | files | sessions | field values |
|---|---|---|---|
| corpus (all Arkime test pcaps) | 198/198 | 905/905 | 54176/54176 |
| rules, field ops, custom fields | 198/198 | 880/880 | 58561/58561 |
| Python parsers (API 608) | 28/28 | | 4140/4140 |
| filenameOps | 6/6 | | 959/959 |
| Arkime 7 profile (`arkimeVersion=7`) vs dev7 capture | 203/203 | 1020/1020 | 60720/60720 |

Large inputs (oracle/large/RESULTS.md): 500k / 2.5M-flow scans, a 1.16M-packet mixed capture and 48 bulk HTTP
flows give identical sessions; stock-viewer e2e (e2e/): 0 hard, 0 soft differences.

Benchmark (bench/RESULTS.md; 2-core ARM, same config for both, median of 3, 1 thread):

| workload | mode | Arkime wall / peak RSS | ark-ingest wall / peak RSS |
|---|---|---|---|
| scan.pcap (500k SYN flows) | `--dryrun` | 9.1 s / 3308 MB | 4.4 s / 339 MB |
| scan5.pcap (2.5M flows) | `--dryrun` | killed at 6 GB | 22.4 s / 1233 MB |
| mixed.pcap (481 MB, 1.16M pkts) | `--dryrun` | 16.9 s / 925 MB | 12.2 s / 123 MB |
| bulk.pcap (661 MB, 48 flows) | `--dryrun` | 7.7 s / 113 MB | 2.4 s / 18 MB |
| scan.pcap | ES | 44.9 s, 16.5 CPU-s | 37.9 s, 7.8 CPU-s |
| mixed.pcap | ES | 44.7 s, 28.6 CPU-s | 39.9 s, 15.7 CPU-s |

Under a cgroup limit ark-ingest completes scan5 at 2 GB / 1 GB / 512 MB and mixed at 512 MB (upstream is
killed). Every ES run of both tools indexed exactly the expected docs. With the default gzip level 6
(`compressESLevel`, bench/NOTES.md) ark-ingest sends 51.9 MB for mixed vs upstream's 53.1 MB.

## Quick start

Build (Rust 2024 edition; the `python` feature needs Python 3 dev headers, disable with `--no-default-features`):

```bash
cargo build --release            # target/release/ark-ingest
(cd crates/coordinator && cargo build --release)   # ark-coordinator
(cd crates/spooler && cargo build --release)       # ark-spool
```

Single process, like `capture -r` (an Arkime config.ini works as is):

```bash
ark-ingest --tests  -c config.ini -n node1 -r a.pcap -r b.pcap   # Arkime --tests JSON on stderr
ark-ingest --dryrun -c config.ini -n node1 -r a.pcap --stats-json s.json   # build docs, send nothing
ark-ingest          -c config.ini -n node1 -r a.pcap             # write to ES (elasticsearch=, prefix=)
ark-ingest --flows auto -c config.ini -n flows1 -r export.nfcapd # flow records -> packet-less sessions
ark-ingest --help        # usage: --threads, -o key=value, --index-group, ...
```

The ES must be initialised by Arkime's `db.pl init` (template version >= 83). Exit code 4 means documents were
dead-lettered; the final accounting line balances packets read against sessions and named discard reasons.

Coordinator + workers (Postgres + a shared filesystem):

```bash
ark-coordinator print-default-config > coord.yaml   # edit database/ES/scanner settings
ark-coordinator --config coord.yaml serve           # HTTP API :8090, migrations applied at start
ark-ingest worker -c config.ini --coordinator http://localhost:8090 --streams 4 \
    --checkpoint-dir /data/ckpt --spill-dir /var/tmp/ark
ark-ingest reenrich --help                          # WISE backfill job
```

Kubernetes: Helm chart `deploy/helm/ark-ingest` (docs/DEPLOY.md §3), local cluster with KEDA and the stock
viewer via `WITH_KEDA=1 WITH_VIEWER=1 deploy/kind/up.sh` (§6), 200-interface scale test
`tests/worker/scaletest.py`.

## Verifying

```bash
scripts/all-oracles.sh                          # corpus, rules, python, filenameOps, magic, arkime7 vs upstream goldens
cargo test --release                            # unit + integration tests
(cd crates/coordinator && cargo test --release) # needs Postgres (ARKCOORD_TEST_DB) and ES (ARKCOORD_TEST_ES)
tests/worker/wtest.py                           # worker chaos/split/dup/overlap/late/budget/wise tests
```

## CI, fuzzing and the dev stack

`.github/workflows/ci.yml` runs on every push/PR (Rust 1.93.1 pinned; fuzzing on nightly):

| job | what | local equivalent |
|---|---|---|
| lint | rustfmt check (`rustfmt.toml`), clippy `-D warnings` for the workspace, coordinator, spooler | `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings` |
| deny | cargo-deny advisories, licenses, bans, sources (`deny.toml`) for all three lockfiles | `cargo deny check`, `cargo deny --manifest-path crates/coordinator/Cargo.toml --config deny.toml check` |
| test | `cargo test --release --workspace` + spooler, with the upstream `tests/` corpus | `cargo test --release` |
| coordinator | coordinator tests with Postgres 18 and ES 8.15 service containers | `(cd crates/coordinator && cargo test --release)` |
| oracle | builds upstream capture at da152a668 (`scripts/build-oracle.sh --deps`), checks the goldens are reproducible, runs `scripts/all-oracles.sh` | `scripts/build-oracle.sh && oracle/gen-goldens.sh /tmp/g && python3 oracle/compare.py oracle/goldens /tmp/g` |
| fuzz-smoke | every fuzz target for 60 s | `fuzz/run-all.sh 60` |

Fuzzing (cargo-fuzz / libFuzzer, needs a nightly toolchain: `rustup toolchain install nightly`,
`cargo install cargo-fuzz`). The targets in `fuzz/fuzz_targets/` share the harness `src/fuzzkit.rs`:
`pcap_file` (reader), `link` (decoder, one linktype per input), `tcp_any` (TCP/UDP/SCTP reassembly and classifier
dispatch), parser groups `dns`, `http`, `tls` (tls/certs/dtls/quic/ssh/openvpn), `smb` (smb/dcerpc/ntlm),
`smtp` (smtp/mime/imap/pop3), `asn1` (snmp/krb5/ldap/m3ua+tcap), `flow_export` (NetFlow v5/v9, IPFIX, sFlow) and
`wise_reply` (WISE `/get` reply decoder). Flow-style targets turn the input into a synthetic conversation
(handshake, both directions, gaps, retransmissions, reordering) so the whole path from decoder to document
builder runs.

```bash
python3 fuzz/seeds.py /path/to/arkime/tests/pcap fuzz/corpus   # seed corpora (run-all.sh does this if missing)
JOBS=2 fuzz/run-all.sh 120                     # every target for 2 min; crashes land in fuzz/artifacts/
cargo +nightly fuzz run -O dns                 # one target, open-ended
cargo test --release --test fuzz_regress       # replays tests/fuzz-regressions/<target>/* on stable
```

A crash or timeout gets a minimal fix and its input copied to `tests/fuzz-regressions/<target>/`.

Dev stack (`dev/`): ES 8.15 (2 GB heap), Postgres 18, the stock viewer and WISE from the pinned Arkime checkout
(node 22 containers, checkout mounted read-only) and the coordinator. Host ports are +20000 so they do not clash
with a local Arkime: ES 29200, Postgres 25432, viewer 28005, WISE 28081, coordinator 28090.

```bash
dev/up.sh        # starts everything, db.pl init for prefix "dev", viewer user admin/admin
dev/down.sh -v   # stop and delete the volumes
```

## Repository layout

| path | contents |
|---|---|
| `src/` | main crate: reader, decode, session/tcp, shards + engine, mem/spill, db (documents), esout, writer (pcap rewrite), rules, fieldops, wise, `parsers/` (58 protocol parsers + util), `python/`, `flows/`, `worker/` |
| `crates/es-sink` | bulk ES client (retries, dead letters, gzip) |
| `crates/arkime-pcap` | Arkime writer-simple format (zstd/gzip, aes-256-ctr) |
| `crates/coordinator` | `ark-coordinator`: ledger, leases, scanner, finalize, delete and re-enrich jobs (Postgres) |
| `crates/spooler` | `ark-spool`: PCAP-over-IP, TZSP and flow UDP to rolling pcap files |
| `tests/` | Rust integration tests, `worker/` (wtest, kindtest, scaletest), `flows/`, `spool/`, `python/`, `viewer_ux/` |
| `oracle/` | upstream goldens and comparison scripts: corpus, `rules/`, `python/`, `wise/`, `filenameops/`, `large/` |
| `e2e/` | stock-viewer end-to-end harness and baselines |
| `bench/` | benchmark drivers, raw results, RESULTS.md, NOTES.md, deletion and kind scale results |
| `deploy/` | Helm chart, kind scripts, Grafana dashboard |
| `docker/` | Dockerfiles for ark-ingest and ark-coordinator |
| `scripts/` | parity, all-oracles, build-oracle (upstream capture at the pin), cgroup runs, grouped-index tooling |
| `fuzz/` | cargo-fuzz targets, seed builder, run-all script |
| `dev/` | docker compose dev stack |
| `.github/workflows/` | CI |

## Documentation

- `PLAN.md` — requirements, design and the phase plan (phases 0–10).
- `PROGRESS.md` — status per phase, how each is verified, known gaps.
- `ARCHITECTURE.md` — module map, threading, memory model, parser API, Python host, worker.
- `DEVIATIONS.md` — every intentional difference from Arkime, and Arkime quirks matched for parity.
- `docs/DEPLOY.md` — architecture, images, Helm, viewer config (incl. thousands of nodes), sizing, kind, WISE backfill, monitoring, worker tests.
- `docs/INPUTS.md` — flow sources and the spooler.
- `docs/CI.md` — running `.github/workflows/ci.yml` locally with nektos/act (`dev/act.sh`), per-job results.
- `docs/DELETION.md` — shared vs grouped index layout and per-interface deletion benchmark.
- `docs/PARSER-PORTING-BRIEF.md` — rules for porting an Arkime parser.
- `bench/RESULTS.md`, `bench/NOTES.md` — benchmark against upstream; `oracle/large/RESULTS.md` — large differential runs.
- `e2e/README.md` — viewer end-to-end checks.
