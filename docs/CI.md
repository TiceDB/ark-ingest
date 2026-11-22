# CI

`.github/workflows/ci.yml` (jobs and local equivalents: README.md "CI, fuzzing and the dev stack").
The repository has not been pushed, so the workflow has not run on GitHub; it has been run job by job
with [nektos/act](https://github.com/nektos/act), which executes the real workflow file (the same
actions, services and steps) in containers.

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
