# Development image for the Rust back-end
# It only contains the toolchain: the source code is mounted at run time
FROM docker.io/library/rust:1.100.1-slim-bookworm

# Formatter and linter used by `make backend-lint`
RUN rustup component add rustfmt clippy

ENV CARGO_TERM_COLOR=always

WORKDIR /app/backend