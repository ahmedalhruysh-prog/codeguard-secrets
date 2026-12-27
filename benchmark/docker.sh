#!/bin/sh
set -eu
cd "$(dirname "$0")"
: "${LAB:?}"
exec docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --log-driver none --memory 2g --cpus 2 --pids-limit 256 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=256m -v "$PWD:/bench:ro" -v "$LAB/data:/data:ro" --entrypoint python cg-eval:9 "/bench/${ENTRY:-run}.py" "$@"
