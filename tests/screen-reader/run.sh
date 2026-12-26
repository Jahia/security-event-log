#!/bin/sh
# Reads the settings screen with the Orca screen reader, in a container with a virtual display.
# Usage: run.sh BASE_URL [OUT_DIR], for a Jahia on this machine that has the module and the user of
# tests/lab/cluster-user.groovy. The container needs the folder .lab/ for the secret of that user.
# Nothing opens on the desktop and nothing is spoken aloud: the sound goes to a null device.
set -eu
url=${1:?usage: run.sh BASE_URL [OUT_DIR]}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${2:-$here/out}
mkdir -p "$out"
# Docker reads a relative path as the name of a volume.
out=$(cd "$out" && pwd)
docker build -q -t security-event-log-orca:local "$here" >/dev/null
# The user 0 of the container reads the mounted folders with a rootless Docker and with a usual one.
docker run --rm -u 0 -e HOME=/root --network host --shm-size=1g \
    -v "$here:/work:ro" -v "$out:/out" -v "$root/.lab:/lab:ro" \
    security-event-log-orca:local sh /work/session.sh "$url"
