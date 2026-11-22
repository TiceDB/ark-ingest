# syntax=docker/dockerfile:1.7
# ark-ingest: the worker / CLI binary (repository root crate).
#
# Build from the repository root:
#   docker build -f docker/ark-ingest.Dockerfile -t ark-ingest:dev .
# Build args:
#   CARGO_BUILD_JOBS  parallel rustc jobs (default 1; raise on bigger build hosts)
#   FEATURES          extra cargo features (e.g. "python"); "" uses the crate defaults
#   NO_DEFAULT_FEATURES=1  build without default features (e.g. no embedded CPython)
#   PYTHON=ft         embed a free-threaded CPython (python3.14t, built from source into /opt/python3.14t)
#                     instead of Debian's libpython, for `pythonMode=free-threaded` (docs/DEPLOY.md §2)
#   PYTHON_FT_SRC     CPython source for PYTHON=ft: a URL or a tarball / directory in the build context
#                     (default: the python.org 3.14.4 release tarball)
# The runtime ships Python 3 (libpython + stdlib) because the engine embeds CPython via PyO3
# (cargo feature `python`) for Python parsers (PLAN §4.12). Builder and runtime use the same Debian
# release so libpython's soname matches.
ARG DEBIAN=bookworm
ARG RUST_VERSION=1.93
ARG PYTHON=system

# PYTHON=system: nothing extra (Debian's python3-dev / libpython3.11)
FROM debian:${DEBIAN}-slim AS cpython-system
RUN mkdir -p /opt/python3.14t

# PYTHON=ft: free-threaded CPython (--disable-gil), shared library, rpath to its own lib dir
FROM rust:${RUST_VERSION}-slim-${DEBIAN} AS cpython-ft
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential pkg-config xz-utils libssl-dev zlib1g-dev \
      libffi-dev libbz2-dev liblzma-dev libsqlite3-dev libreadline-dev libgdbm-dev uuid-dev \
 && rm -rf /var/lib/apt/lists/*
ARG PYTHON_FT_SRC=https://www.python.org/ftp/python/3.14.4/Python-3.14.4.tar.xz
ARG CARGO_BUILD_JOBS=1
# a local tarball is extracted by ADD, a URL is not: handle both (and a plain source directory)
ADD ${PYTHON_FT_SRC} /tmp/cpython-src/
RUN set -eux; cd /tmp/cpython-src; \
    for t in *.tar.*; do [ -f "$t" ] && tar xf "$t" && rm -f "$t"; done; \
    src=$(dirname "$(ls configure */configure 2>/dev/null | head -1)"); \
    mkdir /tmp/cpython-build; cd /tmp/cpython-build; \
    "/tmp/cpython-src/$src/configure" --disable-gil --enable-shared --prefix=/opt/python3.14t --with-ensurepip=no \
      LDFLAGS=-Wl,-rpath,/opt/python3.14t/lib; \
    make -j"$CARGO_BUILD_JOBS"; make install; \
    rm -rf /opt/python3.14t/lib/python3.14t/test /tmp/cpython-src /tmp/cpython-build; \
    LD_LIBRARY_PATH=/opt/python3.14t/lib /opt/python3.14t/bin/python3.14t -c 'import sys; assert not sys._is_gil_enabled()'

FROM cpython-${PYTHON} AS cpython

FROM rust:${RUST_VERSION}-slim-${DEBIAN} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
COPY --from=cpython /opt/python3.14t /opt/python3.14t
WORKDIR /src
COPY . .
ARG CARGO_BUILD_JOBS=1
ARG FEATURES=""
ARG NO_DEFAULT_FEATURES=""
ARG PYTHON
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} CARGO_INCREMENTAL=0 PYO3_PYTHON=python3
RUN --mount=type=cache,id=ark-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=ark-ingest-target,target=/src/target \
    set -eux; \
    if [ "$PYTHON" = ft ]; then \
      export PYO3_PYTHON=/opt/python3.14t/bin/python3.14t LD_LIBRARY_PATH=/opt/python3.14t/lib \
             RUSTFLAGS="-C link-arg=-Wl,-rpath,/opt/python3.14t/lib" CARGO_TARGET_DIR=target/ft; \
    fi; \
    args="--release --locked --bin ark-ingest"; \
    [ -n "$FEATURES" ] && args="$args --features $FEATURES"; \
    [ -n "$NO_DEFAULT_FEATURES" ] && args="$args --no-default-features"; \
    cargo build $args; \
    install -D -m755 ${CARGO_TARGET_DIR:-target}/release/ark-ingest /out/ark-ingest; \
    strip /out/ark-ingest

FROM debian:${DEBIAN}-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini ca-certificates gettext-base libpython3.11 python3 libmagic1 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 ark && useradd -u 10001 -g ark -d /home/ark -m -s /usr/sbin/nologin ark \
 && mkdir -p /spill /data /etc/ark-ingest && chown ark:ark /spill
COPY --from=cpython /opt/python3.14t /opt/python3.14t
COPY --from=build /out/ark-ingest /usr/local/bin/ark-ingest
COPY docker/entrypoint.sh /usr/local/bin/ark-entrypoint
USER 10001:10001
WORKDIR /home/ark
ENV ARK_SPILL_DIR=/spill
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/ark-entrypoint"]
CMD ["ark-ingest", "--help"]
