#!/usr/bin/env bash
# Checks that each directory given sits on dm-crypt (LUKS) storage.
#
#   scripts/check-encrypted-storage.sh <dir> [dir ...]
#
# Pass the database and certificate directories: the bind-mount paths (PGDATA_DIR,
# CERTS_DIR), or for named volumes their mountpoints:
#   docker volume inspect -f '{{.Mountpoint}}' fleetwright_pgdata
#   podman volume inspect -f '{{.Mountpoint}}' fleetwright_pgdata
# Exit status 0 only if every directory is on a device stacked on dm-crypt. It cannot see
# encryption done by a cloud provider; such a disk is reported as not on dm-crypt, so
# check the provider's settings by hand in that case.
set -uo pipefail

if [ "$#" -eq 0 ]; then
    echo "usage: $0 <dir> [dir ...]" >&2
    exit 2
fi

status=0
for dir in "$@"; do
    if [ ! -d "$dir" ]; then
        echo "FAIL $dir: not a directory"
        status=1
        continue
    fi
    src=$(findmnt -n -o SOURCE --target "$dir" 2>/dev/null | head -n 1)
    src=${src%%\[*}   # a bind mount shows as /dev/x[/subdir]
    if [ -z "$src" ]; then
        echo "FAIL $dir: no backing device found"
        status=1
        continue
    fi
    # lsblk -s lists the device and everything under it; LUKS shows up as "crypt".
    if lsblk -s -n -o TYPE "$src" 2>/dev/null | tr -d ' ' | grep -qx crypt; then
        echo "ok   $dir: on dm-crypt ($src)"
    else
        echo "FAIL $dir: $src is not on dm-crypt (LUKS)"
        status=1
    fi
done
exit "$status"
