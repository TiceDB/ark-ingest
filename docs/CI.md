# CI

`.github/workflows/ci.yml` (jobs and local equivalents: README.md "CI, fuzzing and the dev stack").
All six jobs pass on GitHub-hosted runners (ubuntu-24.04, x86_64) since 2026-11-27; see "GitHub-hosted
runners" below for the fixes the first hosted runs needed. Before that the workflow was run job by job with
[nektos/act](https://github.com/nektos/act), which executes the real workflow file (the same actions,
services and steps) in containers.

## Running CI locally with act

```bash
sudo apt-get install -y golang-go && go install github.com/nektos/act@v0.2.97   # -> ~/go/bin/act
dev/act.sh --dind-up            # isolated Docker daemon for act (dind, tcp://127.0.0.1:23750)
dev/act.sh lint                 # one job at a time: lint deny test coordinator oracle fuzz-smoke
dev/act.sh --dind-down          # removes the daemon and every image/container act created in it
```

Act-only settings live outside ci.yml:

- `.actrc` (project file, only flags act allows there): runner image mapping
  `ubuntu-24.04=catthehacker/ubuntu:act-24.04`, and `GIT_CONFIG_*` env that rewrites
  `https://github.com/arkime/arkime.git` to a read-only bind mount of the local upstream checkout
  (`insteadOf`; `safe.directory=*` because the mount is owned by another uid), so the test, oracle and
  fuzz-smoke clones need no network. The checkout must contain the pinned commit (da152a668).
- `dev/act.sh`: the flags act refuses in a project `.actrc` because they reach host resources: the
  bind mount (`ARKIME_SRC`, default /home/ubuntu/arkime), `--container-daemon-socket=-` (no job needs
  the Docker socket), `--no-cache-server`, `--artifact-server-path`.
- Why a dind daemon: the coordinator job's services publish host ports 5432 and 9200 (the job reaches them
  on localhost, as on GitHub). On a dev box those ports are usually taken (local Postgres, the Arkime dev
  Elasticsearch); inside dind they are free, and cleanup is one `--dind-down`.

Act limitations seen (not workflow bugs): `Swatinem/rust-cache` and `actions/upload-artifact` cannot reach
act's cache/artifact servers from inside dind (they bind to the host address), so every run is a cold
build and the `if: failure()` artifact upload fails; the cache server is disabled (`--no-cache-server`).
The box is aarch64, so the runner image is the arm64 variant (GitHub's ubuntu-24.04 is x86_64).

## Results (act 0.2.97, 2026-11-22, 2 cores / 11 GB aarch64, cold cache, branch ci-act after merging master)

Durations are wall clock of the whole act job (image start to cleanup) on a box shared with other builds,
so they vary run to run (lint took 7m52s on an earlier run).

| job | result | duration | notes |
|---|---|---|---|
| lint | pass | 3m38s | rustfmt + clippy `-D warnings` (workspace, coordinator, spooler) |
| deny (3 manifests) | pass | 1m07s | advisories, bans, licenses, sources ok for all three lockfiles |
| test | pass | 5m09s | workspace + spooler |
| coordinator | pass | 12m59s | Postgres 18 + ES 8.15.0 service containers (run before the master merge, which does not touch crates/coordinator) |
| oracle | pass | 9m18s | capture build 1m04s; goldens reproducible; all-oracles: corpus 198/198, rules 198/198, python 35/35, filenameops 12/12, magic 219/219, arkime7 203/203 files identical |
| fuzz-smoke | pass | 13m34s | nightly + cargo-fuzz install; 11 targets x 60 s, JOBS=2, no crashes |

Workflow bugs act found (would also fail on GitHub), fixed on ci-act:

1. lint: `tests/ja4plus.rs` and `src/python/mod.rs` were not rustfmt-clean (ja4plus and py-ft merges).
2. test, oracle: the GeoLite2 City/ASN, RIR and OUI files are gitignored upstream (its `tests/tests.pl`
   downloads them), so a fresh clone lacks them; `scripts/fetch-test-data.sh` fetches them from
   arkime-test-data (byte-identical to the dev box copies).
3. test: libpcap is dlopen()ed to compile BPF filters (rules tests); the runner image does not ship it,
   now installed with `libpcap-dev`. `tests/rules_oracle.rs` now prints ark-ingest's stderr on failure.
4. oracle: `scripts/build-oracle.sh --deps` missed `libnl-genl-3-dev` (capture links `-lnl-genl-3`).
5. oracle: the magic suite compared against goldens made with the dev box's libmagic (file-5.46);
   ubuntu-24.04 has 5.45 (4/219 files differed). CI now regenerates the magic goldens with the freshly
   built upstream capture on the runner before `scripts/all-oracles.sh`.

## GitHub-hosted runners (2026-11-27)

The first runs on GitHub failed three jobs that passed under act; none of the failures were in ark-ingest's
output, all were environment differences act does not reproduce:

1. deny: `cargo-deny-action` runs in a Docker container whose working directory is the checkout
   (`/github/workspace`); `--config ${{ github.workspace }}/deny.toml` named the host path, which does not
   exist in the container, so cargo-deny used its default policy (every license rejected). Under act the
   host and container paths are the same. Fixed: `--config deny.toml`.
2. test, oracle: on an AWS-hosted runner (the same job passed on an Azure-hosted one) the runner user could
   not reach `/home/ubuntu/arkime/tests` through the symlink; most likely that image has an `ubuntu` user
   whose home is mode 0750 (not confirmed). A symlink to a checkout elsewhere is not enough either:
   `oracle/filenameops` matches filenameOps regexes against the pcap's real path, and with the checkout under
   `/home/runner/...` the `(\w)\1` rule tagged the "nn" in "runner" (6/12 files differed). `scripts/ci-arkime-dir.sh` creates a runner-owned `/home/ubuntu/arkime`
   (search permission on the parent) and the jobs check out into it.
3. fuzz-smoke: LeakSanitizer reported the field registry snapshots that `field::define_runtime` replaces
   (25 flow fields defined on the first `flow_export` input). They are never freed by design; they are now
   kept reachable in `field::RETIRED`, so leak detection is on for every target (`wise_reply` no longer
   needs `detect_leaks=0`). The act run did not report it (most likely LeakSanitizer could not run in act's container); a local
   run outside containers reproduces it on the old code.

Open: `flow_export` runs at ~14 inputs/s (about 850 per 60 s smoke run, against 24k-270k for the other
targets), so the smoke run covers little of it.
