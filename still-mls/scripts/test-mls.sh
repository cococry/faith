#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'HELP'
Usage: ./scripts/test-mls.sh [--vectors-only | --rfc-checks]
Set MLSPP_SOURCE_DIR to an external MLSpp checkout.
HELP
}

case "${1:-}" in
    '') ;;
    --vectors-only|--rfc-checks) ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
if (( $# > 1 )); then
    usage >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
client="$repo/still-client"
mls="$repo/still-mls"
reference="${MLSPP_SOURCE_DIR:-$repo/reference/mlspp}"
reference_build="${MLSPP_BUILD_DIR:-$reference/build}"

if [[ ! -f "$reference/CMakeLists.txt" ]]; then
    printf 'Set MLSPP_SOURCE_DIR to an MLSpp source checkout.\n' >&2
    exit 1
fi

test_dir=$(mktemp -d)
cleanup() {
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
build_native still-proto
build_native still-mls
build_native still-client

"${CXX:-c++}" -std=c++17 -Wall -Wextra \
    -I"$mls/include" -I"$client/include" -I"$repo/still-proto/include" \
    -I"$repo/third_party" \
    -I"$reference/include" -I"$reference_build/include" \
    -I"$reference/lib/mls_vectors/include" -I"$reference/lib/bytes/include" \
    -I"$reference/lib/tls_syntax/include" -I"$reference/lib/hpke/include" \
    "$mls/scripts/mls-vectors.cpp" \
    -Wl,--start-group "$client/build/libstill_client.a" \
    "$mls/build/libstill_mls.a" -Wl,--end-group \
    "$repo/still-proto/build/libstill_proto.a" \
    "$reference_build/lib/mls_vectors/libmls_vectors.a" "$reference_build/libmlspp.a" \
    "$reference_build/lib/hpke/libhpke.a" "$reference_build/lib/tls_syntax/libtls_syntax.a" \
    "$reference_build/lib/bytes/libbytes.a" -lcrypto -lssl -pthread -o "$test_dir/mls-vectors"
"$test_dir/mls-vectors" "$test_dir/identity.bin"
