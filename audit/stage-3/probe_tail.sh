#!/bin/bash
# probe_tail.sh IMAGE: the tail through the published port, then on a shared Docker network.
cd "$(dirname "$0")" || exit 1
net=$(docker network create audit-probe) || exit 1
c=$(docker run -d --network audit-probe --name audit-probe-service --cpus 2 --memory 3g \
    -e PORT=8080 -p 127.0.0.1:18290:8080 "$1")
trap 'docker rm -f -v "$c" >/dev/null; docker network rm "$net" >/dev/null' EXIT
sleep 3
for i in 1 2; do
  echo "published port, run $i"; /home/hello/dfenv/bin/python -B probe_tail.py http://127.0.0.1:18290
  echo "same network, run $i"
  docker run --rm --network audit-probe -v "$PWD:/probe:ro" --entrypoint python df-harness-runner:latest \
    -B /probe/probe_tail.py http://audit-probe-service:8080
done
