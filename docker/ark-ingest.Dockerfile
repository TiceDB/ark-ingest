# syntax=docker/dockerfile:1.7
# ark-ingest: the worker / CLI binary (repository root crate).
#
# Build from the repository root:
#   docker build -f docker/ark-ingest.Dockerfile -t ark-ingest:dev .
# Build args:
#   CARGO_BUILD_JOBS  parallel rustc jobs (default 1; raise on bigger build hosts)
#   FEATURES          extra cargo features (e.g. "python"); "" uses the crate defaults
#   NO_DEFAULT_FEATURES=1  build without default features (e.g. no embedded CPython)
# The runtime ships Python 3 (libpython + stdlib) because the engine embeds CPython via PyO3
# (cargo feature `python`) for Python parsers (PLAN §4.12). Builder and runtime use the same Debian
# release so libpython's soname matches.
ARG DEBIAN=bookworm
ARG RUST_VERSION=1.93

FROM rust:${RUST_VERSION}-slim-${DEBIAN} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
ARG CARGO_BUILD_JOBS=1
ARG FEATURES=""
ARG NO_DEFAULT_FEATURES=""
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} CARGO_INCREMENTAL=0 PYO3_PYTHON=python3
RUN --mount=type=cache,id=ark-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=ark-ingest-target,target=/src/target \
    set -eux; \
    args="--release --locked --bin ark-ingest"; \
    [ -n "$FEATURES" ] && args="$args --features $FEATURES"; \
    [ -n "$NO_DEFAULT_FEATURES" ] && args="$args --no-default-features"; \
    cargo build $args; \
    install -D -m755 target/release/ark-ingest /out/ark-ingest; \
    strip /out/ark-ingest

FROM debian:${DEBIAN}-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini ca-certificates gettext-base libpython3.11 python3 libmagic1 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 ark && useradd -u 10001 -g ark -d /home/ark -m -s /usr/sbin/nologin ark \
 && mkdir -p /spill /data /etc/ark-ingest && chown ark:ark /spill
COPY --from=build /out/ark-ingest /usr/local/bin/ark-ingest
COPY docker/entrypoint.sh /usr/local/bin/ark-entrypoint
USER 10001:10001
WORKDIR /home/ark
ENV ARK_SPILL_DIR=/spill
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/ark-entrypoint"]
CMD ["ark-ingest", "--help"]
