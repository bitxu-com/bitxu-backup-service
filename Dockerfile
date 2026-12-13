FROM rust:1.85-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/bitxu-backup-service /usr/local/bin/bitxu-backup-service
ENV BITXU_BACKUP_PORT=8090
ENV BITXU_BACKUP_DATA_DIR=/var/lib/bitxu-backup-service
EXPOSE 8090
VOLUME ["/var/lib/bitxu-backup-service"]
ENTRYPOINT ["/usr/local/bin/bitxu-backup-service"]
