# syntax=docker/dockerfile:1
ARG BASE_IMAGE=debian:bookworm-slim
FROM ${BASE_IMAGE} AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential libssl-dev libpq-dev ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY third_party ./third_party
COPY still-proto ./still-proto
COPY still-server ./still-server
RUN cd still-proto && cc -o nob nob.c && ./nob && \
    cd ../still-server && cc -o nob nob.c && ./nob && strip build/still-server

FROM ${BASE_IMAGE} AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 libpq5 postgresql-client openssl ca-certificates && rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 still && useradd --uid 10001 --gid 10001 --no-create-home still
WORKDIR /app
COPY --from=build /src/still-server/build/still-server /app/still-server
COPY still-db/migrations /app/migrations
COPY deploy/migrate.sh /app/migrate.sh
USER 10001:10001
EXPOSE 4433
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD timeout 3 openssl s_client -connect 127.0.0.1:4433 </dev/null >/dev/null 2>&1 || exit 1
ENTRYPOINT ["/app/still-server"]
