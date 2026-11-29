#!/bin/bash
# Runs FleetWright's pkgops (facts and scan, read-only) inside real distro containers.
#
#   tests/distro/run.sh                       (from anywhere; podman or docker)
#   DISTRO_IMAGES="docker.io/library/debian:12" tests/distro/run.sh   (a subset)
#
# Each image gets the same fleetwright/pkgops.py the agentless server installs on a host.
# Exits non-zero if any image fails. Containers are removed afterwards. Needs network
# access to the package mirrors. Not in CI: pulling five images is too slow for every push.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
ENGINE="${CONTAINER_ENGINE:-$(command -v podman || command -v docker || true)}"
if [ -z "$ENGINE" ]; then
    echo "Needs podman or docker." >&2
    exit 2
fi
IMAGES=(${DISTRO_IMAGES:-
    docker.io/library/debian:12
    registry.access.redhat.com/ubi9/ubi
    docker.io/library/rockylinux:9
    docker.io/library/almalinux:9
    quay.io/rockylinux/rockylinux:10
    docker.io/library/almalinux:10
    registry.fedoraproject.org/fedora:latest
})
fail=0
for img in "${IMAGES[@]}"; do
    out=$("$ENGINE" run --rm \
        -v "$ROOT/fleetwright/pkgops.py:/opt/fw/pkgops.py:ro,Z" \
        -v "$HERE/inner.sh:/opt/fw/inner.sh:ro,Z" \
        "$img" bash /opt/fw/inner.sh 2>&1)
    rc=$?
    line=$(printf '%s\n' "$out" | grep '^RESULT ' | tail -1)
    if [ $rc -ne 0 ] || [ -z "$line" ]; then
        fail=1
        echo "FAIL $img (exit $rc)"
        printf '%s\n' "$out" | tail -20
    else
        echo "$img ${line#RESULT }"
    fi
done
exit $fail
