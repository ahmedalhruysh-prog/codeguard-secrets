#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --log-driver none --memory 2g --cpus 2 --pids-limit 256 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=256m -v "$PWD/benchmark:/bench:ro" -v "$PWD/evaluation91:/review:ro" -v "$LAB/data:/data:ro" -v "$FRESH:/fresh:ro" -v "$ENGINE:/new91:ro" --entrypoint python cg-eval:9 "/review/${ENTRY:-run91}.py" "$@"
