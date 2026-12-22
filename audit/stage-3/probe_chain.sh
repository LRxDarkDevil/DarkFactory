#!/bin/bash
# probe_chain.sh IMAGE: probe_chain.py against a container of its own, held to spec section 2
cd "$(dirname "$0")" || exit 1
until mkdir ../../../checks/RUNNING 2>/dev/null; do sleep 2; done
id=$(docker run -d --cpus 2 --memory 3g -e PORT=8080 -p 127.0.0.1:18391:8080 "$1")
trap 'docker rm -f -v "$id" >/dev/null; rmdir /mnt/c/darkfactory/band-work/checks/RUNNING' EXIT
sleep 3
/home/hello/dfenv/bin/python -B probe_chain.py http://127.0.0.1:18391
