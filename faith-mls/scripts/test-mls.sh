#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'HELP'
Usage: ./scripts/test-mls.sh [--vectors-only | --rfc-checks]
Set MLSPP_SOURCE_DIR to an external MLSpp checkout.
HELP
}

vectors_only=false
case "${1:-}" in
    '') ;;
    --vectors-only|--rfc-checks) vectors_only=true ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
if (( $# > 1 )); then
    usage >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
client="$repo/faith-client"
mls="$repo/faith-mls"
ui="$repo/faith-ui"
reference="${MLSPP_SOURCE_DIR:-$repo/reference/mlspp}"
reference_build="${MLSPP_BUILD_DIR:-$reference/build}"

if [[ ! -f "$reference/CMakeLists.txt" ]]; then
    printf 'Set MLSPP_SOURCE_DIR to an MLSpp source checkout.\n' >&2
    exit 1
fi

test_dir=$(mktemp -d)
db=
server_pid=
cleanup() {
    if [[ -n "$server_pid" ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi

    if [[ -n "$db" ]]; then
        docker stop "$db" >/dev/null 2>&1 || true
    fi

    rm -rf -- "$test_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

build_native() (
    cd -- "$repo/$1"
    if [[ ! -x ./nob ]]; then
        "${CC:-cc}" nob.c -o nob
    fi

    ./nob build
)

cmake -S "$reference" -B "$reference_build" -DTESTING=OFF
cmake --build "$reference_build" --target mls_vectors --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"
build_native faith-proto
build_native faith-mls
build_native faith-client

"${CXX:-c++}" -std=c++17 -Wall -Wextra \
    -I"$mls/include" -I"$client/include" -I"$repo/faith-proto/include" \
    -I"$repo/third_party" \
    -I"$reference/include" -I"$reference_build/include" \
    -I"$reference/lib/mls_vectors/include" -I"$reference/lib/bytes/include" \
    -I"$reference/lib/tls_syntax/include" -I"$reference/lib/hpke/include" \
    "$mls/scripts/mls-vectors.cpp" \
    -Wl,--start-group "$client/build/libfaith_client.a" \
    "$mls/build/libfaith_mls.a" -Wl,--end-group \
    "$repo/faith-proto/build/libfaith_proto.a" \
    "$reference_build/lib/mls_vectors/libmls_vectors.a" "$reference_build/libmlspp.a" \
    "$reference_build/lib/hpke/libhpke.a" "$reference_build/lib/tls_syntax/libtls_syntax.a" \
    "$reference_build/lib/bytes/libbytes.a" -lcrypto -lssl -pthread -o "$test_dir/mls-vectors"
"$test_dir/mls-vectors" "$test_dir/identity.bin"

if $vectors_only; then
    exit 0
fi

if [[ -n "${FAITH_TEST_PORT:-}" || -n "${FAITH_TEST_CA:-}" ]]; then
    : "${FAITH_TEST_PORT:?Set FAITH_TEST_PORT together with FAITH_TEST_CA}"
    : "${FAITH_TEST_CA:?Set FAITH_TEST_CA together with FAITH_TEST_PORT}"
    export FAITH_TEST_PORT FAITH_TEST_CA
else
    build_native faith-server

    admin_password=$(openssl rand -hex 16)
    printf '%s\n' "$admin_password" > "$test_dir/db_admin_password"
    openssl rand -hex 16 > "$test_dir/db_app_password"
    db=$(docker run --rm --detach --publish 127.0.0.1::5432 \
        --tmpfs /var/lib/postgresql/data \
        --env POSTGRES_DB=faith --env POSTGRES_USER=faith_admin \
        --env "POSTGRES_PASSWORD=$admin_password" \
        --mount "type=bind,src=$test_dir/db_admin_password,dst=/run/secrets/db_admin_password,readonly" \
        --mount "type=bind,src=$test_dir/db_app_password,dst=/run/secrets/db_app_password,readonly" \
        --mount "type=bind,src=$repo/deploy/migrate.sh,dst=/app/migrate.sh,readonly" \
        --mount "type=bind,src=$repo/faith-db/migrations,dst=/app/migrations,readonly" \
        "${POSTGRES_IMAGE:-postgres:17-bookworm}")
    for ((attempt = 0; attempt < 60; attempt++)); do
        if docker exec "$db" pg_isready -q -h 127.0.0.1 -U faith_admin -d faith; then
            break
        fi

        sleep 0.25
    done

    if (( attempt == 60 )); then
        docker logs "$db" >&2
        exit 1
    fi

    docker exec -e PGHOST=127.0.0.1 -e PGUSER=faith_admin -e PGDATABASE=faith \
        "$db" sh /app/migrate.sh
    endpoint=$(docker port "$db" 5432)

    export FAITH_DATABASE_URL="host=127.0.0.1 port=${endpoint##*:} dbname=faith user=faith_app sslmode=disable"
    export FAITH_DATABASE_PASSWORD_FILE="$test_dir/db_app_password"
    export FAITH_TLS_CERT_FILE="$test_dir/cert.pem"
    export FAITH_TLS_KEY_FILE="$test_dir/key.pem"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
        -keyout "$FAITH_TLS_KEY_FILE" -out "$FAITH_TLS_CERT_FILE" \
        > "$test_dir/openssl.log" 2>&1 || { cat "$test_dir/openssl.log" >&2; exit 1; }

    FAITH_TEST_PORT=$(python3 - <<'PYPORT'
import socket
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    print(listener.getsockname()[1])
PYPORT
)
    export FAITH_TEST_PORT FAITH_TEST_CA="$FAITH_TLS_CERT_FILE"
    "$repo/faith-server/build/faith-server" --port "$FAITH_TEST_PORT" \
        > "$test_dir/server.log" 2>&1 &
    server_pid=$!
fi

if ! cargo test --locked --manifest-path "$ui/Cargo.toml" \
    client::mls_delivery_tests:: -- --ignored; then
    if [[ -n "$server_pid" ]]; then
        cat "$test_dir/server.log" >&2
    fi

    exit 1
fi
