#!/bin/sh
# Installs this clone on fresh Linux images and runs check.sh in each, with a
# restart of the host in the middle.
#
#     tests/install/run.sh                  the three below
#     tests/install/run.sh ubuntu:24.04     one of your choosing, if it has apt
#
# It needs Docker. Building an image fetches packages from the distribution
# and setuptools from PyPI. The host then runs on a network with no way out.
# It runs systemd, which Docker only allows in a privileged container.
# The images stay, so that the next run is quick:
#     docker rmi $(docker images -q anti-artex-install-check)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
bases=${*:-debian:12-slim ubuntu:24.04 debian:13-slim}

work=$(mktemp -d)
net=anti-artex-install-check-$$
host=$net
docker network create --internal "$net" > /dev/null
trap 'docker rm -f "$host" > /dev/null 2>&1; docker network rm "$net" > /dev/null; rm -rf "$work"' EXIT

# The files git tracks, as they are in the working tree.
mkdir "$work/repo"
(cd "$here/../.." && git ls-files -z | tar --null -T - -cf -) | tar -xf - -C "$work/repo"
cp "$here/Dockerfile" "$here/check.sh" "$work/"

booted() {
    for try in $(seq 30); do
        if docker exec "$host" systemctl is-active -q nginx 2> /dev/null; then return 0; fi
        sleep 1
    done
    echo "FAIL  nginx did not start"
    return 1
}

failed=""
for base in $bases; do
    tag=anti-artex-install-check:$(printf %s "$base" | tr -c 'a-z0-9' '-')
    docker build -q -t "$tag" --build-arg BASE="$base" "$work" > /dev/null
    docker run -d --name "$host" --privileged --network "$net" "$tag" > /dev/null
    if booted && docker exec "$host" sh /check.sh \
            && docker restart "$host" > /dev/null \
            && booted && docker exec "$host" sh /check.sh restarted; then
        :
    else
        failed="$failed $base"
    fi
    docker rm -f "$host" > /dev/null
    echo
done
if [ -n "$failed" ]; then
    echo "failed on:$failed"
    exit 1
fi
echo "passed on: $bases"
