#!/bin/bash
set -e

cd "$(dirname "$0")"

# Check for --rebuild flag
if [ "$1" = "--rebuild" ]; then
    echo "Rebuilding..."
    make clean
    make
    shift
elif [ ! -f build/license_test_app ]; then
    echo "Binary not found, building..."
    make
fi

exec build/license_test_app "$@"
