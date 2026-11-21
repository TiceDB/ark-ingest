# syntax=docker/dockerfile:1.7
# ark-coordinator: control plane (crates/coordinator, its own Cargo.lock).
#
# Build from the repository root:
#   docker build -f docker/ark-coordinator.Dockerfile -t ark-coordinator:dev .
# Build args: CARGO_BUILD_JOBS (default 1).
ARG DEBIAN=bookworm
ARG RUST_VERSION=1.93

FROM rust:${RUST_VERSION}-slim-${DEBIAN} AS build
WORKDIR /src
COPY crates/coordinator/ .
ARG CARGO_BUILD_JOBS=1
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} CARGO_INCREMENTAL=0
RUN --mount=type=cache,id=ark-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=ark-coordinator-target,target=/src/target \
    set -eux; \
    cargo build --release --locked --bin ark-coordinator; \
    install -D -m755 target/release/ark-coordinator /out/ark-coordinator; \
    strip /out/ark-coordinator

FROM debian:${DEBIAN}-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini ca-certificates gettext-base \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 ark && useradd -u 10001 -g ark -d /home/ark -m -s /usr/sbin/nologin ark
COPY --from=build /out/ark-coordinator /usr/local/bin/ark-coordinator
COPY docker/entrypoint.sh /usr/local/bin/ark-entrypoint
USER 10001:10001
WORKDIR /home/ark
EXPOSE 8090
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/ark-entrypoint"]
CMD ["sh", "-c", "exec ark-coordinator --config \"${ARK_CONFIG:-/etc/ark-coordinator/coordinator.yaml}\" serve"]
