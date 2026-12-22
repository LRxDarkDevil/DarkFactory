#!/bin/bash
# run_quarters.sh IMAGE "ARGS" ["ARGS" ...]: play `compare_loss.py ARGS` for each argument, one
# after another, against one container. The caller holds checks/RUNNING.
cd "$(dirname "$0")" || exit 1
image=$1; shift
id=$(docker run -d --cpus 2 --memory 3g -e PORT=8080 -p 127.0.0.1:18301:8080 "$image") || exit 1
trap 'docker rm -f -v "$id" >/dev/null' EXIT
sleep 3
for args in "$@"; do
  echo "== $args"
  /home/hello/dfenv/bin/python -B compare_loss.py --url http://127.0.0.1:18301 $args --jobs 2
done
