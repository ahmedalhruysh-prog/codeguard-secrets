#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --log-driver none --memory 2g --cpus 2 --pids-limit 256 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=256m -v "$PWD/benchmark:/bench:ro" -v "$PWD/review91:/trialcode:ro" -v "$PWD/confidence91:/review:ro" -v "$BLIND:/blind:ro" -v "$PWD/evaluation91:/previous:ro" -v "$LAB/data:/data:ro" -v "$FRESH:/fresh:ro" -v "$TRIAL:/trial:ro" -v "$BEFORE:/before:ro" -v "$ENGINE:/codeguard:ro" --entrypoint python cg-eval:9 "/review/${ENTRY:-run}.py"
