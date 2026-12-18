#!/usr/bin/env bash
# Runs the lab. See README.md in this folder.
set -euo pipefail
cd "$(dirname "$0")"

HOST=anti-artex-range-artex-host-1
UPLINK=anti-artex-range_uplink
ARTEX_IMAGES="artex:local artex-runner:local artex-worker:local artex-egress-proxy:local"

# The lab's model server: an Ollama process of its own, apart from the one this
# machine's user runs. ARTEX keeps a planner, a worker and two smaller
# conversations going at once. With a single slot each call threw out the
# previous conversation's state and read its whole prompt again, 100 seconds
# for the worker's 16,500 tokens. One slot per conversation avoids that. The
# 8-bit cache halves the memory the extra slots cost.
MODEL_PORT=11435
MODEL_SLOTS=4
MODEL_CONTEXT=32768
MODEL_PID=captures/model-server.pid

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
setup)
    # One-time preparation. A step is skipped when its result already exists.
    pinned=$(cat ARTEX_COMMIT)
    if [ ! -d vendor/artex/.git ]; then
        git clone https://github.com/BaaRai/ARTEX.git vendor/artex
        git -C vendor/artex checkout --quiet "$pinned"
    fi
    if [ "$(git -C vendor/artex rev-parse HEAD)" != "$pinned" ]; then
        echo "setup: vendor/artex is not at the pinned commit $pinned" >&2
        exit 1
    fi

    if [ ! -f lab.env ]; then
        (umask 077
         printf 'POSTGRES_PASSWORD=%s\nARTEX_RUNNER_TOKEN=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > lab.env
         printf 'ARTEX_EGRESS_NET=aar-egress\nARTEX_CAPTURE_NET=aar-capture\nARTEX_BIND_ADDR=0.0.0.0\n' >> lab.env
         printf 'ARTEX_TASK_EXTRA_HOSTS=shop.lab.test:198.51.100.20\n' >> lab.env)
    fi

    # A lab certificate authority, and a shop certificate signed by it. The CA
    # key stays in edge/certs, which no container except the edge can read.
    mkdir -p captures/sensor edge/certs edge/ca edge/canary
    if [ ! -f edge/ca/lab-ca.crt ]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=anti-artex lab CA" \
            -keyout edge/certs/lab-ca.key -out edge/ca/lab-ca.crt 2>/dev/null
        rm -f edge/certs/shop.crt
    fi
    if [ ! -f edge/certs/shop.crt ]; then
        openssl req -newkey rsa:2048 -nodes -subj "/CN=shop.lab.test" \
            -keyout edge/certs/shop.key -out edge/certs/shop.csr 2>/dev/null
        printf 'subjectAltName=DNS:shop.lab.test,IP:198.51.100.20\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > edge/certs/shop.ext
        openssl x509 -req -in edge/certs/shop.csr -CA edge/ca/lab-ca.crt -CAkey edge/certs/lab-ca.key \
            -CAcreateserial -days 397 -extfile edge/certs/shop.ext -out edge/certs/shop.crt 2>/dev/null
        rm -f edge/certs/shop.csr edge/certs/shop.ext
    fi
    openssl verify -CAfile edge/ca/lab-ca.crt edge/certs/shop.crt >/dev/null

    missing=0
    for image in $ARTEX_IMAGES; do
        docker image inspect "$image" >/dev/null 2>&1 || missing=1
    done
    if [ "$missing" = 1 ]; then
        (cd vendor/artex
         docker compose --env-file ../../lab.env build artex artex-runner
         docker compose --env-file ../../lab.env --profile build-only build artex-worker artex-egress-proxy)
    fi
    echo "setup: done"
    ;;

up)
    docker compose -f compose.yml up -d --build
    ;;

down)
    docker compose -f compose.yml --profile benign down --remove-orphans
    ;;

model-up)
    if curl -fsS -o /dev/null "http://127.0.0.1:$MODEL_PORT/api/version" 2>/dev/null; then
        echo "model-up: already serving on 127.0.0.1:$MODEL_PORT"
        exit 0
    fi
    mkdir -p captures
    OLLAMA_HOST=127.0.0.1:$MODEL_PORT OLLAMA_NUM_PARALLEL=$MODEL_SLOTS \
        OLLAMA_CONTEXT_LENGTH=$MODEL_CONTEXT OLLAMA_FLASH_ATTENTION=1 \
        OLLAMA_KV_CACHE_TYPE=q8_0 OLLAMA_NO_CLOUD=1 \
        nohup ollama serve > captures/model-server.log 2>&1 &
    echo $! > "$MODEL_PID"
    for _ in $(seq 20); do
        if curl -fsS -o /dev/null "http://127.0.0.1:$MODEL_PORT/api/version" 2>/dev/null; then
            echo "model-up: serving on 127.0.0.1:$MODEL_PORT, $MODEL_SLOTS slots of $MODEL_CONTEXT tokens"
            exit 0
        fi
        sleep 0.5
    done
    echo "model-up: no answer on 127.0.0.1:$MODEL_PORT, see captures/model-server.log" >&2
    exit 1
    ;;

model-down)
    if [ -f "$MODEL_PID" ]; then
        kill "$(cat "$MODEL_PID")" 2>/dev/null || true
        rm -f "$MODEL_PID"
    fi
    ;;

shoppers)
    # shoppers [N] [MINUTES]: N benign shoppers, each a container with an
    # address of its own, visiting the shop for MINUTES.
    count=${2:-3}
    minutes=${3:-30}
    mkdir -p captures/benign
    for _ in $(seq "$count"); do
        docker compose -f compose.yml --profile benign run -d --rm shopper --minutes "$minutes" >/dev/null 2>&1
    done
    echo "shoppers: $count started for $minutes minutes, records go to captures/benign/"
    ;;

canary)
    # Plants canary routes at the edge, imitating the paths in the access log.
    # Shoppers have to have used the shop first, or there is nothing to imitate.
    mkdir -p edge/canary
    (cd .. && python3 -m anti_artex canary --access-log range/captures/access.log \
        --secret-file range/canary.secret --out range/edge/canary)
    docker compose -f compose.yml exec edge nginx -s reload
    # The reload takes a moment. Ask the edge for the page until it carries the script.
    script=$(sed -n 's/.*"script_path": "\(.*\)".*/\1/p' edge/canary/canary.json)
    for _ in $(seq 20); do
        if docker compose -f compose.yml exec edge wget -q -O - http://127.0.0.1/ | grep -q "$script"; then
            echo "canary: the shop's pages now carry $script"
            exit 0
        fi
        sleep 0.5
    done
    echo "canary: the shop's page does not carry $script" >&2
    exit 1
    ;;

watch)
    # anti-artex itself, following the edge's access log and the sensor's TLS log.
    planted=()
    [ -f edge/canary/canary.json ] && planted=(--canary range/edge/canary/canary.json)
    shift
    cd .. && exec python3 -m anti_artex watch --access-log range/captures/access.log \
        --ssl-log range/captures/sensor/ssl.log "${planted[@]}" "$@"
    ;;

canary-off)
    rm -f edge/canary/*
    docker compose -f compose.yml exec edge nginx -s reload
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

artex-reset)
    # Back to an ARTEX that has never seen the target: no database, keys, task
    # files or leftover task containers and networks. The images stay. Nothing
    # else lives in the nested engine, so everything in it can go.
    in_host sh -c 'ids=$(docker ps -aq); [ -z "$ids" ] || docker rm -f $ids >/dev/null
        docker volume prune -af >/dev/null; docker network prune -f >/dev/null; rm -rf /lab/artex'
    rm -f console.secret
    "$0" artex-up
    ;;

artex-logs)
    shift
    artex_compose logs "$@"
    ;;

*)
    echo "usage: $0 {setup|up|down|model-up|model-down|shoppers|canary|canary-off|watch|check|load|artex-up|artex-down|artex-reset|artex-logs}" >&2
    exit 2
    ;;
esac
