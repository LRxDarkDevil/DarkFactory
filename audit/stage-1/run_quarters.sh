#!/bin/bash
# run_quarters.sh IMAGE LOGDIR "ARGS" ["ARGS" ...]: one container per argument, side by side,
# each playing `compare_loss.py ARGS` against its own service. Baselines must be cached first
# when two of them would compute one.
cd "$(dirname "$0")" || exit 1
image=$1; logs=$2; shift 2; mkdir -p "$logs"; ids=(); port=18300; n=0
trap 'docker rm -f -v "${ids[@]}" >/dev/null' EXIT
for args in "$@"; do
  port=$((port + 1)); n=$((n + 1))
  ids+=("$(docker run -d --cpus 2 --memory 3g -e PORT=8080 -p 127.0.0.1:$port:8080 "$image")")
  { sleep 3; /home/hello/dfenv/bin/python -B compare_loss.py --url http://127.0.0.1:$port $args --jobs 2; } \
    > "$logs/quarters-$n.log" 2>&1 &
  waits+=($!)
done
wait "${waits[@]}"
for i in $(seq $n); do echo "== ${!i}"; cat "$logs/quarters-$i.log"; done
