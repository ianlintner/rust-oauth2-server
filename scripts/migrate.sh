#!/bin/bash
# Script to run Flyway migrations

set -e

echo "Running Flyway migrations..."

# Pin Flyway Docker image to specific digest for security
# Update this digest when intentionally upgrading Flyway
FLYWAY_IMAGE="flyway/flyway:10@sha256:43592cc125eb0594d9b013e8dced2fa67d473c091abaa5dec03b22f49e682949"

# Check if Flyway is available
if ! command -v flyway &> /dev/null; then
    echo "Flyway not found. Using Docker to run migrations..."
    
    # Run Flyway via Docker with pinned image digest
    docker run --rm \
        -v "$(pwd)/migrations/sql:/flyway/sql" \
        -v "$(pwd)/flyway.conf:/flyway/conf/flyway.conf" \
        "${FLYWAY_IMAGE}" \
        migrate
else
    echo "Using local Flyway installation..."
    flyway -configFiles=flyway.conf migrate
fi

echo "Migrations completed successfully!"
