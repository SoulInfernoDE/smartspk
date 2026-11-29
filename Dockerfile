# syntax=docker/dockerfile:1
# Builds from source. Released images are made from the released binaries, see
# deploy/docker/Dockerfile.release.
FROM rust:1-alpine AS build
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY .cargo .cargo
COPY crates crates
COPY xtask xtask
RUN cargo build --release --locked -p smartspk

FROM scratch
COPY --from=build --chown=0:0 /src/target/release/smartspk /smartspk
USER 65532:65532
EXPOSE 8080
ENV SMARTSPK_CONFIG=/etc/smartspk/smartspk.toml
# No HEALTHCHECK: Docker writes to the disk for every single check. Whoever wants
# one can set it, see deploy/docker/compose.yaml.
ENTRYPOINT ["/smartspk"]
CMD ["serve", "/packages"]
