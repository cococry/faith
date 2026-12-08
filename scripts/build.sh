#!/bin/bash

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

build_command="${1:-build}"

if (( $# > 1 )) || [[ "$build_command" != build && "$build_command" != release ]]; then
    echo "Usage: $0 [build|release]" >&2
    exit 1
fi

build_project() {
    local project="$1"

    echo "Building $project..."

    (
        cd "$project" || exit 1
        cc -o nob nob.c || exit 1
        ./nob "$build_command"
    )

    if [ $? -eq 0 ]; then
        echo -e "${GREEN}✓ $project built successfully${NC}"
    else
        echo -e "${RED}✗ $project build failed${NC}"
        return 1
    fi
}


build_project faith-proto || exit 1
build_project faith-server || exit 1
cd faith-server
./nob chain
cd ..
build_project faith-mls || exit 1
build_project faith-client || exit 1
build_project faith-ui
