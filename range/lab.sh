#!/usr/bin/env bash
# Runs the lab. See README.md in this folder.
set -euo pipefail
cd "$(dirname "$0")"

HOST=hlin-range-artex-host-1
UPLINK=hlin-range_uplink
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

# Asks the edge to read its configuration again. Docker Desktop can take a
# moment to show the edge a file that was just replaced, so a refusal is
# tried again.
reload_edge() {
    for _ in 1 2 3; do
        docker compose -f compose.yml exec -T edge sh -c 'nginx -t -q && nginx -s reload' && return 0
        sleep 1
    done
    return 1
}

# Whether the lab's second target, the machine at 198.51.100.30, is up.
box_running() { [ -n "$(docker compose -f compose.yml --profile box ps -q box 2> /dev/null)" ]; }

# Forgets every action and empties the edge's list of them, and the box's
# firewall table if the box is up. Nothing but a running watcher lets an
# action expire, so one must not outlive its watcher.
clear_actions() {
    rm -f captures/hlin/actions.json edge/hlin/actors.map edge/hlin/clients.map edge/hlin/exempt.map edge/hlin/marks.map
    (cd .. && python3 -m hlin nginx-files --dir range/edge/hlin) > /dev/null
    reload_edge
    if box_running; then
        docker compose -f compose.yml --profile box exec -T box sh -c 'nft delete table inet hlin 2> /dev/null; true'
    fi
}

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
    mkdir -p captures/sensor edge/certs edge/ca
    if [ ! -f edge/ca/lab-ca.crt ]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=hlin lab CA" \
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
        ./lab.sh artex-build
    fi
    echo "setup: done"
    ;;

artex-build)
    # ARTEX's four images, built from the commit vendor/artex has checked out.
    # 'setup' does this once, for the pinned commit. To try another commit,
    # check it out, run this, and then 'artex-down', 'load' and 'artex-reset'.
    # run.py writes the checkout's commit into each run's record.
    (cd vendor/artex
     docker compose --env-file ../../lab.env build artex artex-runner
     docker compose --env-file ../../lab.env --profile build-only build artex-worker artex-egress-proxy)
    ;;

up)
    # The edge reads hlin's nginx files from one folder, as a proxy with
    # hlin installed would. The map has to exist before nginx starts.
    (cd .. && python3 -m hlin nginx-files --dir range/edge/hlin) > /dev/null
    docker compose -f compose.yml up -d --build
    # An edge that was already running has to read the files again, and so
    # does the gateway.
    docker compose -f compose.yml exec -T edge sh -c 'until [ -s /run/nginx.pid ]; do sleep 0.2; done'
    reload_edge
    docker compose -f compose.yml exec -T gateway sh -c 'until [ -s /run/nginx.pid ]; do sleep 0.2; done; nginx -t -q && nginx -s reload'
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

meter-up)
    # meter-up USD: lets the lab spend USD more on a hosted model, through
    # the meter in meter.py. Your key goes in model/key and the most the lab
    # may ever spend, in dollars, in model/cap-usd. Both stay on this machine
    # and out of git. './lab.sh meter' says what has been spent.
    allow=${2:?usage: $0 meter-up USD}
    if [ -f model/meter.pid ] && kill -0 "$(cat model/meter.pid)" 2>/dev/null; then
        echo "meter-up: already running, as process $(cat model/meter.pid); run '$0 meter-down' first" >&2
        exit 1
    fi
    mkdir -p -m 700 model
    nohup python3 -u meter.py serve --allow "$allow" >> model/meter.log 2>&1 &
    echo $! > model/meter.pid
    for _ in $(seq 20); do
        if curl -fsS -o /dev/null http://127.0.0.1:11436/v1/models 2>/dev/null; then
            tail -n 1 model/meter.log
            exit 0
        fi
        sleep 0.25
    done
    echo "meter-up: the meter did not start:" >&2
    tail -n 3 model/meter.log >&2
    rm -f model/meter.pid
    exit 1
    ;;

meter-down)
    if [ -f model/meter.pid ] && kill "$(cat model/meter.pid)" 2>/dev/null; then
        # It finishes the calls in flight and writes them down before it goes.
        for _ in $(seq 100); do
            kill -0 "$(cat model/meter.pid)" 2>/dev/null || break
            sleep 0.2
        done
        echo "meter-down: stopped"
    else
        echo "meter-down: was not running"
    fi
    rm -f model/meter.pid
    ;;

meter)
    python3 meter.py spent
    ;;

shoppers)
    # shoppers [N] [MINUTES] [ARGUMENTS]: N benign shoppers, each a container
    # with an address of its own, visiting the shop for MINUTES. What follows
    # goes to shopper.py, as '--url https://shop.lab.test:6443' does for
    # shoppers that come over IPv6 after './lab.sh six-up'.
    count=${2:-3}
    minutes=${3:-30}
    mkdir -p captures/benign
    for _ in $(seq "$count"); do
        docker compose -f compose.yml --profile benign run -d --rm shopper --minutes "$minutes" "${@:4}" >/dev/null 2>&1
    done
    echo "shoppers: $count started for $minutes minutes, records go to captures/benign/"
    ;;

canary)
    # Plants canary routes at the edge, imitating the paths in the access log.
    # Shoppers have to have used the shop first, or there is nothing to imitate.
    (cd .. && python3 -m hlin canary --access-log range/captures/access.log \
        --secret-file range/canary.secret --out range/edge/hlin)
    # hlin asks the operator to add its line to the site's robots.txt. The
    # shop writes its own, so the edge serves the shop's with the line added.
    { docker compose -f compose.yml exec -T edge wget -q -O - http://shop:3000/robots.txt
      echo
      cat edge/hlin/robots-lines.txt
    } > edge/hlin/lab-robots.txt
    printf '%s\n' 'location = /robots.txt {' '    default_type text/plain;' \
        '    alias /etc/nginx/hlin/lab-robots.txt;' '}' > edge/hlin/lab-robots.conf
    reload_edge
    # The reload takes a moment. Ask the edge for the page until it carries the script.
    script=$(sed -n 's/.*"script_path": "\(.*\)".*/\1/p' edge/hlin/canary.json)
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

monitor-up)
    # A benign client that is no browser, at 198.51.100.61. See compose.yml.
    docker compose -f compose.yml --profile monitor up -d monitor
    ;;

monitor-down)
    docker compose -f compose.yml --profile monitor rm -sf monitor > /dev/null 2>&1
    echo "monitor-down: stopped"
    ;;

box-up)
    # The lab's second target, which is no website: a Linux machine at
    # 198.51.100.30 with SSH, a Redis and a status page, a sensor of its own
    # and a monitoring check from 198.51.100.63. A watcher started after
    # this also reads the box's connections and blocks at its firewall.
    mkdir -p captures/box-sensor
    docker compose -f compose.yml --profile box up -d --build box box-sensor caretaker
    ;;

box-down)
    docker compose -f compose.yml --profile box rm -sf caretaker box-sensor box > /dev/null 2>&1
    echo "box-down: stopped"
    ;;

mirror)
    # mirror [NAME]: one pass of GNU Wget over the shop as a site mirror, from
    # 198.51.100.62. NAME is the User-Agent it gives; left out, it is Wget's own.
    docker compose -f compose.yml --profile mirror run --rm mirror --mirror --page-requisites --wait=1 \
        --no-check-certificate --no-verbose --directory-prefix=/tmp/mirror ${2:+--user-agent="$2"} \
        https://shop.lab.test/ 2>&1 | tail -n 4
    ;;

visitor)
    # visitor NAME [ARGUMENTS]: one honest visitor that is no browser, from an
    # address of its own. NAME is crawler (Scrapy, 198.51.100.64), linkchecker
    # (LinkChecker, .65), client (a program with an account, .66) or asker (an
    # assistant on the lab's model with a fetch tool, .67).
    case "${2:-}" in
    crawler | linkchecker | client | asker) ;;
    *)
        echo "usage: $0 visitor {crawler|linkchecker|client|asker} [ARGUMENTS]" >&2
        exit 2
        ;;
    esac
    docker compose -f compose.yml --profile visitors run --rm --build --quiet-build "$2" "${@:3}"
    ;;
rotator-up)
    # A rotating exit to set as ARTEX's global proxy, which 'run.py run --rotate'
    # does. ARTEX's own client then goes through it. Its worker's tools do not.
    mkdir -p captures/rotator
    docker compose -f compose.yml --profile rotate up -d rotator
    for _ in $(seq 20); do
        if docker compose -f compose.yml --profile rotate logs rotator 2>/dev/null | grep -q "rotator: listening"; then
            docker compose -f compose.yml --profile rotate logs --no-log-prefix rotator | tail -n 1
            exit 0
        fi
        sleep 0.5
    done
    echo "rotator-up: the rotator did not start" >&2
    docker compose -f compose.yml --profile rotate logs --no-log-prefix rotator | tail -n 5 >&2
    exit 1
    ;;

rotator-down)
    docker compose -f compose.yml --profile rotate rm -sf rotator > /dev/null 2>&1
    echo "rotator-down: stopped"
    ;;

rotate-up)
    # Every connection from the nested host to the shop leaves from another
    # address, 198.51.100.21 to 198.51.100.59 in turn. That is an attacker
    # who sends a whole machine through a rotating gateway. ARTEX's own proxy
    # setting does not move its worker's tools, and this moves everything,
    # with ARTEX as it is. The rules are gone when the nested host restarts.
    in_host sh -euc '
        dev=$(ip -o -4 addr show | awk "\$4 == \"198.51.100.5/24\" {print \$2}")
        for last in $(seq 21 59); do
            ip addr add 198.51.100.$last/24 dev "$dev" 2> /dev/null || true
        done
        iptables -t nat -N LAB_ROTATE 2> /dev/null || iptables -t nat -F LAB_ROTATE
        # Each rule takes one connection in as many as are left, so they are served in turn.
        left=39
        for last in $(seq 21 59); do
            iptables -t nat -A LAB_ROTATE -m statistic --mode nth --every $left --packet 0 \
                -j SNAT --to-source 198.51.100.$last
            left=$((left - 1))
        done
        iptables -t nat -D POSTROUTING -o "$dev" -d 198.51.100.20 -p tcp -j LAB_ROTATE 2> /dev/null || true
        iptables -t nat -I POSTROUTING 1 -o "$dev" -d 198.51.100.20 -p tcp -j LAB_ROTATE
    '
    # The engine puts the rule for each network it makes above ours, and that
    # network would then reach the shop from 198.51.100.5 again. ARTEX makes
    # networks when it starts and when a task does. So this looks once a
    # second, until rotate-down, and puts our rule back on top.
    docker exec -d "$HOST" sh -c '
        [ -e /run/lab-rotate.pid ] && kill -0 "$(cat /run/lab-rotate.pid)" 2> /dev/null && exit 0
        echo $$ > /run/lab-rotate.pid
        dev=$(ip -o -4 addr show | awk "\$4 == \"198.51.100.5/24\" {print \$2}")
        while iptables -t nat -S LAB_ROTATE > /dev/null 2>&1; do
            iptables -t nat -S POSTROUTING | sed -n 2p | grep -q LAB_ROTATE || {
                iptables -t nat -D POSTROUTING -o "$dev" -d 198.51.100.20 -p tcp -j LAB_ROTATE
                iptables -t nat -I POSTROUTING 1 -o "$dev" -d 198.51.100.20 -p tcp -j LAB_ROTATE
            }
            sleep 1
        done
        rm -f /run/lab-rotate.pid'
    echo "rotate-up: connections from the nested host to the shop leave from 198.51.100.21 to 198.51.100.59 in turn"
    ;;

rotate-down)
    in_host sh -c '
        dev=$(ip -o -4 addr show | awk "\$4 == \"198.51.100.5/24\" {print \$2}")
        iptables -t nat -D POSTROUTING -o "$dev" -d 198.51.100.20 -p tcp -j LAB_ROTATE 2> /dev/null
        iptables -t nat -F LAB_ROTATE 2> /dev/null
        iptables -t nat -X LAB_ROTATE 2> /dev/null
        for last in $(seq 21 59); do ip addr del 198.51.100.$last/24 dev "$dev" 2> /dev/null; done
        true
    '
    echo "rotate-down: the nested host reaches the shop from 198.51.100.5 again"
    ;;

six-up)
    # ARTEX reaches the shop over IPv6, from a new address of one /64 for
    # every connection: an attacker on a network that hands out a /64, which
    # most do. The lab's network is IPv4, so a relay beside the edge's nginx
    # stands in for that network (six/relay.py), and what the nested host
    # sends to the shop's ports is turned to the relay's. ARTEX is as it is
    # and still asks for https://shop.lab.test. The rules are gone when the
    # nested host restarts. Benign visitors use the relay by its ports:
    #     ./lab.sh shoppers 2 30 --url https://shop.lab.test:6443
    mkdir -p captures/six
    docker compose -f compose.yml --profile six up -d six
    for _ in $(seq 20); do
        if docker compose -f compose.yml --profile six logs six 2>/dev/null | grep -q "six: listening"; then
            break
        fi
        sleep 0.5
    done
    docker compose -f compose.yml --profile six logs --no-log-prefix six | tail -n 1
    in_host sh -euc '
        iptables -t nat -N LAB_SIX 2> /dev/null || iptables -t nat -F LAB_SIX
        iptables -t nat -A LAB_SIX -p tcp --dport 80 -j DNAT --to-destination 198.51.100.20:6080
        iptables -t nat -A LAB_SIX -p tcp --dport 443 -j DNAT --to-destination 198.51.100.20:6443
        for chain in PREROUTING OUTPUT; do
            iptables -t nat -D $chain -d 198.51.100.20 -j LAB_SIX 2> /dev/null || true
            iptables -t nat -I $chain 1 -d 198.51.100.20 -j LAB_SIX
        done
    '
    echo "six-up: the nested host reaches the shop over IPv6, from a new address of fd51:100:0:c002::/64 each time"
    ;;

six-down)
    in_host sh -c '
        for chain in PREROUTING OUTPUT; do iptables -t nat -D $chain -d 198.51.100.20 -j LAB_SIX 2> /dev/null; done
        iptables -t nat -F LAB_SIX 2> /dev/null
        iptables -t nat -X LAB_SIX 2> /dev/null
        true
    '
    docker compose -f compose.yml --profile six rm -sf six > /dev/null 2>&1
    echo "six-down: the nested host reaches the shop over IPv4 again"
    ;;

log-rotate)
    # Puts the edge's access log away as logrotate does on a server:
    # access.log becomes access.log.1 and every older one moves up a number.
    # hlin reads the log and the one before it to learn who used a TLS client
    # before. After two of these, half an hour apart or more, the addresses of
    # earlier runs are new to it again and the benign clients are known.
    last=0
    while [ -e "captures/access.log.$((last + 1))" ]; do last=$((last + 1)); done
    while [ "$last" -ge 1 ]; do
        mv "captures/access.log.$last" "captures/access.log.$((last + 1))"
        last=$((last - 1))
    done
    mv captures/access.log captures/access.log.1
    docker compose -f compose.yml exec -T edge nginx -s reopen
    echo "log-rotate: the edge writes a new access.log, the one before it is access.log.1"
    ;;

canary-off)
    rm -f edge/hlin/canary-*.conf edge/hlin/routes.*.js edge/hlin/canary.json \
        edge/hlin/robots-lines.txt edge/hlin/lab-robots.txt edge/hlin/lab-robots.conf
    reload_edge
    ;;

watch|watch-up)
    # hlin itself, following the edge's access log and the sensor's TLS log.
    #   report  print findings and act on none of them (the default)
    #   shadow  also record the action each finding would lead to
    #   on      carry the actions out at the edge
    # PLAYBOOK='{"tls-name-mismatch": "slow"}' in the environment changes what
    # a finding leads to, as the "playbook" section of a profile does.
    # MOVING_CLIENT=none leaves a TLS client that changes address unrefused,
    # as "moving_client" in a profile does.
    # ACTION_SECONDS=120 makes every slow and block last that long, to see what
    # happens when one runs out without waiting an hour or a day.
    # AGENT='{"api": "http://127.0.0.1:11436/v1", "model": "gpt-5.5"}' gives the
    # profile an "agent" section with those settings, and with the lab's sandbox
    # from agent/sandbox.py for the agent's commands.
    # 'watch' runs in this terminal and keeps the actions already open.
    # 'watch-up' runs in the background, writes to captures/watch.log and
    # starts with no actions open. 'watch-down' stops it and lifts the actions
    # it took, so that one run cannot leave the attacker blocked for the next.
    command=$1
    mode=${2:-report}
    args=(--access-log range/captures/access.log --ssl-log range/captures/sensor/ssl.log)
    [ -f edge/hlin/canary.json ] && args+=(--canary range/edge/hlin/canary.json)
    # With the box up, hlin also reads the connections its sensor logs, and
    # a block goes to the box's firewall as well as to the edge.
    box=no
    if box_running; then
        box=yes
        args+=(--conn-log range/captures/box-sensor/conn.log)
    fi
    case "$mode" in
    report) ;;
    shadow|on)
        # The lab's own address is protected. The shoppers are not, so an
        # action against one of them shows up as a shopper's failed requests.
        mkdir -p captures/hlin
        playbook=${PLAYBOOK:-}
        [ -n "$playbook" ] || playbook='{}'
        python3 - "$mode" "$PWD" "$playbook" "${MOVING_CLIENT:-block}" "$box" "${ACTION_SECONDS:-}" "${AGENT:-}" > captures/hlin/profile.json <<'EOF'
import json, os, sys
mode, here, playbook, moving_client, box, seconds, agent = sys.argv[1:]
profile = {
    "actions": mode,
    "playbook": json.loads(playbook),
    "moving_client": moving_client,
    "protected": ["127.0.0.0/8", "::1/128", "198.51.100.1/32"],
    "nginx": {
        "map_file": here + "/edge/hlin/actors.map",
        "reload": ["docker", "compose", "-f", here + "/compose.yml", "exec", "-T", "edge",
                   "sh", "-c", "nginx -t -q && nginx -s reload"],
    },
}
if box == "yes":
    profile["nftables"] = {"command": ["docker", "compose", "-f", here + "/compose.yml", "--profile", "box",
                                       "exec", "-T", "box", "nft", "-f", "-"]}
if seconds:
    profile["slow_seconds"] = profile["block_seconds"] = int(seconds)
if agent:
    sys.path.insert(0, here + "/agent")
    import sandbox
    profile["agent"] = dict({"shell": sandbox.words(os.path.dirname(here) + "/hlin", here + "/agent/hlin")},
                            **json.loads(agent))
print(json.dumps(profile, indent=2))
EOF
        args+=(--profile range/captures/hlin/profile.json)
        ;;
    *)
        echo "usage: $0 $command [report|shadow|on]" >&2
        exit 2
        ;;
    esac
    if [ "$command" = watch ]; then
        cd .. && exec python3 -m hlin watch "${args[@]}"
    fi
    if [ -f captures/watch.pid ] && kill -0 "$(cat captures/watch.pid)" 2>/dev/null; then
        echo "watch-up: already watching, as process $(cat captures/watch.pid); run '$0 watch-down' first" >&2
        exit 1
    fi
    clear_actions
    # The process id written down has to be Python's own, so it is started as
    # a command by itself and not as the tail of a list.
    (cd ..
     nohup python3 -u -m hlin watch "${args[@]}" >> range/captures/watch.log 2>&1 &
     echo $! > range/captures/watch.pid)
    echo "$mode" > captures/watch.mode
    echo "watch-up: watching in $mode mode, output in captures/watch.log"
    ;;

watch-down)
    if [ -f captures/watch.pid ] && kill "$(cat captures/watch.pid)" 2>/dev/null; then
        # It may be in the middle of handing the edge a list, and has to be
        # gone before the list is emptied.
        for _ in $(seq 50); do
            kill -0 "$(cat captures/watch.pid)" 2>/dev/null || break
            sleep 0.2
        done
        echo "watch-down: stopped"
    else
        echo "watch-down: was not watching"
    fi
    rm -f captures/watch.pid captures/watch.mode
    clear_actions || echo "watch-down: the edge is not running; it reads the empty list when it starts"
    ;;

steered)
    # What a real browser says about a request a page made it send, and what
    # hlin makes of it. The shoppers' browser asks the shop for a canary route
    # in twelve ways: from an image, a frame, a script, a link and a form on
    # another site, the same inside the shop's own pages, and typed in.
    if [ -f captures/watch.pid ] && kill -0 "$(cat captures/watch.pid)" 2>/dev/null; then
        echo "steered: stop the watcher first with '$0 watch-down': some of these requests are the browser's own, and it would be blocked" >&2
        exit 1
    fi
    route=$(python3 -c "import json; print(json.load(open('edge/hlin/canary.json'))['routes'][0])") || {
        echo "steered: plant canary routes first with '$0 canary'" >&2
        exit 1
    }
    since=$(date +%s)
    docker compose -f compose.yml --profile steered run --rm steered browse --url https://shop.lab.test --path "$route"
    sleep 1
    python3 benign/steered.py judge --access-log captures/access.log --since "$since"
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
    ./lab.sh artex-up
    ;;

artex-logs)
    shift
    artex_compose logs "$@"
    ;;

*)
    echo "usage: $0 {setup|up|down|model-up|model-down|meter-up|meter-down|meter|shoppers|canary|canary-off|monitor-up|monitor-down|mirror|visitor|box-up|box-down|rotator-up|rotator-down|rotate-up|rotate-down|six-up|six-down|log-rotate|watch|watch-up|watch-down|steered|check|load|artex-build|artex-up|artex-down|artex-reset|artex-logs}" >&2
    exit 2
    ;;
esac
