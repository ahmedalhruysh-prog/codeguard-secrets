#!/bin/sh
set -eu
cd "$(dirname "$0")"
: "${LAB:?}"
umask 077
mkdir "$LAB/results"
dest="$LAB/results"
cp "$LAB/data/labels.json" "$dest/"
for mode in accuracy perf stress expanded holdout; do
    ENTRY=run ./docker.sh "$mode" >"$dest/$mode.jsonl"
done
for mode in features split scale; do
    ENTRY=extra ./docker.sh "$mode" >"$dest/$mode.jsonl"
done
ENTRY=baseline ./docker.sh >"$dest/git-baseline.json"
python3 metrics.py "$dest"
python3 analyze.py "$dest" "$LAB"
python3 charts.py "$dest"
