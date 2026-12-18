#!/usr/bin/env bash
# Runs the lab. See README.md in this folder.
set -euo pipefail
cd "$(dirname "$0")"

HOST=anti-artex-range-artex-host-1
UPLINK=anti-artex-range_uplink
ARTEX_IMAGES="artex:local artex-runner:local artex-worker:local artex-egress-proxy:local"

in_host() { docker exec "$HOST" "$@"; }

# ARTEX's compose project, run inside the nested engine from /lab/artex so that
# its data, keys and skills folders live on the nested host's own filesystem.
artex_compose() {
    in_host docker compose -p artex --project-directory /lab/artex \
        --env-file /range/lab.env \
        -f /lab/artex/docker-compose.yml -f /range/artex.lab.yml "$@"
}

inner_running() { in_host docker ps -q | grep -q .; }

case "${1:-}" in
up)
    docker compose -f compose.yml up -d --build
    ;;

down)
    docker compose -f compose.yml down
    ;;

check)
    ./check.sh
    ;;

load)
    # Copies the ARTEX images built on this machine into the nested engine, and
    # fetches the one image ARTEX pulls by digest. The fetch needs the internet,
    # so the nested host joins the uplink network for its duration only, and
    # only while nothing is running inside it.
    if inner_running; then
        echo "load: containers are running in the nested engine; run '$0 artex-down' first" >&2
        exit 1
    fi
    # shellcheck disable=SC2086
    docker save $ARTEX_IMAGES | docker exec -i "$HOST" docker load
    postgres=$(awk '$1 == "image:" && $2 ~ /^postgres:/ { print $2; exit }' vendor/artex/docker-compose.yml)
    trap 'docker network disconnect "$UPLINK" "$HOST" 2>/dev/null || true' EXIT
    docker network connect "$UPLINK" "$HOST"
    in_host docker pull -q "$postgres"
    docker network disconnect "$UPLINK" "$HOST"
    trap - EXIT
    ./check.sh
    ;;

artex-up)
    ./check.sh
    in_host sh -c 'mkdir -p /lab/artex && cp /src/docker-compose.yml /lab/artex/ && { [ -d /lab/artex/skills ] || cp -r /src/skills /lab/artex/skills; }'
    artex_compose up -d --no-build
    ;;

artex-down)
    artex_compose down
    ;;

artex-logs)
    shift
    artex_compose logs "$@"
    ;;

*)
    echo "usage: $0 {up|down|check|load|artex-up|artex-down|artex-logs}" >&2
    exit 2
    ;;
esac
