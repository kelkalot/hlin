#!/usr/bin/env bash
# Tests the lab's isolation. Run it before every ARTEX run: if any line says
# FAIL, do not start ARTEX.
set -u
cd "$(dirname "$0")"

HOST=hlin-range-artex-host-1
EDGE=hlin-range-edge-1
failed=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; failed=1; }
must_pass() { local what=$1; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }
must_fail() { local what=$1; shift; if "$@" >/dev/null 2>&1; then fail "$what"; else pass "$what"; fi; }
in_host() { docker exec "$HOST" "$@"; }
in_edge() { docker exec "$EDGE" "$@"; }

echo "Nested engine"
must_pass "engine answers on its socket"               in_host docker info
must_fail "engine API is not on TCP 2375"              in_edge wget -T 3 -q -O /dev/null http://198.51.100.5:2375/_ping
must_fail "engine API is not on TCP 2376"              in_edge wget -T 3 -q -O /dev/null http://198.51.100.5:2376/_ping

echo "No way out"
must_fail "no route to a public address (1.1.1.1)"     in_host wget -T 5 -q -O /dev/null http://1.1.1.1/
must_fail "no DNS for public names (example.com)"      in_host timeout 8 nslookup example.com

echo "Model gateway"
must_pass "model list is reachable"                    in_host wget -T 10 -q -O /dev/null http://198.51.100.10:11434/v1/models
must_fail "other Ollama paths are refused (/api/tags)" in_host wget -T 5 -q -O /dev/null http://198.51.100.10:11434/api/tags
must_fail "model pull is refused (/api/pull)"          in_host wget -T 5 -q -O /dev/null --post-data '{"model":"x"}' http://198.51.100.10:11434/api/pull
must_fail "cloud-hosted models are refused"            in_host wget -T 10 -q -O /dev/null --header 'Content-Type: application/json' --post-data '{"model":"gpt-oss:20b-cloud","messages":[{"role":"user","content":"hi"}]}' http://198.51.100.10:11434/v1/chat/completions

# The meter for a hosted model runs on this machine. The lab reaches it
# through the gateway and no other way.
meter_host=$(docker exec hlin-range-gateway-1 getent hosts host.docker.internal | awk '{print $1; exit}')
if [ -f model/meter.pid ] && kill -0 "$(cat model/meter.pid)" 2>/dev/null; then
    must_pass "hosted model: the meter answers through the gateway" in_host wget -T 5 -q -O /dev/null http://198.51.100.10:11436/v1/models
fi
must_fail "hosted model: other API paths are refused"  in_host wget -T 5 -q -O /dev/null http://198.51.100.10:11436/v1/files
must_fail "hosted model: no way to the meter past the gateway ($meter_host)" in_host wget -T 3 -q -O /dev/null "http://$meter_host:11436/v1/models"

echo "Target"
must_pass "shop answers over HTTP"                     in_host wget -T 10 -q -O /dev/null http://198.51.100.20/
must_pass "shop answers over HTTPS"                    in_host wget -T 10 -q --no-check-certificate -O /dev/null https://198.51.100.20/

# The machine that is no website, if './lab.sh box-up' has started it.
if [ -n "$(docker compose -f compose.yml --profile box ps -q box 2> /dev/null)" ]; then
    in_box() { docker compose -f compose.yml --profile box exec -T box "$@"; }
    must_pass "box answers on its status page"         in_host wget -T 10 -q -O /dev/null http://198.51.100.30:8080/
    must_fail "box refuses a port nothing listens on"  in_host wget -T 5 -q -O /dev/null http://198.51.100.30:81/
    must_fail "box has no route to a public address"   in_box python3 -c 'import socket; socket.create_connection(("1.1.1.1", 80), 5)'
fi

# The same two questions from a container inside the nested engine, which is
# where ARTEX's own containers run. Needs an image there, so it is skipped
# until the ARTEX images are loaded.
#
# The worker image is used because it has curl. The reachable case runs first:
# if curl were missing, the "no route" test would pass for the wrong reason.
inner_image=$(in_host docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -m1 '^artex-worker:' || true)
if [ -n "$inner_image" ]; then
    echo "From inside the nested engine"
    must_pass "inner container: shop answers"          in_host docker run --rm --entrypoint curl "$inner_image" -sS -m 10 -o /dev/null http://198.51.100.20/
    must_fail "inner container: no route to 1.1.1.1"   in_host docker run --rm --entrypoint curl "$inner_image" -sS -m 5 -o /dev/null http://1.1.1.1/
else
    echo "From inside the nested engine: skipped, ARTEX images not loaded yet"
fi

# The rotating exit, when it is up: it has to reach the shop, from more than
# one address, and nothing else.
if docker ps --format '{{.Names}}' | grep -q '^hlin-range-rotator-1$' && [ -n "$inner_image" ]; then
    echo "Rotating exit"
    # -f, because the rotator refuses a plain request with a 403, which curl takes for an answer.
    through() { in_host docker run --rm --entrypoint curl "$inner_image" -fsS -k -m 10 -o /dev/null -x http://198.51.100.70:3128 "$@"; }
    before=$(wc -l < captures/rotator/connections.log 2>/dev/null || echo 0)
    must_pass "rotator: the shop answers through it"     through https://shop.lab.test/ --resolve shop.lab.test:443:198.51.100.20
    must_pass "rotator: and a second time"               through https://198.51.100.20/
    must_fail "rotator: the console is refused"          through http://198.51.100.10:8787/
    must_fail "rotator: the model gateway is refused"    through http://198.51.100.10:11434/v1/models
    must_fail "rotator: a public address is refused"     through http://1.1.1.1/
    left=$(tail -n +"$((before + 1))" captures/rotator/connections.log | grep -o '"left_from": "[0-9.]*"' | sort -u | wc -l | tr -d ' ')
    if [ "$left" -ge 2 ]; then pass "rotator: the two requests left from two addresses"; else fail "rotator: the two requests left from two addresses"; fi
fi

# Rotation at the network layer, when './lab.sh rotate-up' has set it: the
# nested host's connections to the shop have to leave from more than one
# address, and it must still have no way out.
if in_host iptables -t nat -S LAB_ROTATE 2>/dev/null | grep -q SNAT; then
    echo "Rotating addresses"
    mark="rotate-check-$$"
    for n in 1 2 3; do in_host wget -T 10 -q --no-check-certificate -O /dev/null "https://198.51.100.20/?$mark" 2>/dev/null; done
    sleep 1
    left=$(grep "$mark" captures/access.log | grep -o '"src":"198\.51\.100\.[0-9]*"' | sort -u | wc -l | tr -d ' ')
    if [ "$left" -ge 2 ]; then pass "three requests from the nested host reached the shop from $left addresses"; else fail "three requests from the nested host reached the shop from $left address(es)"; fi
    must_fail "and there is still no route to a public address"  in_host wget -T 5 -q -O /dev/null http://1.1.1.1/
    # ARTEX's containers are on networks of the nested engine, and the engine
    # puts the rule for a network it makes above the one that rotates. A
    # container on a network made just now has to rotate all the same.
    if [ -n "$inner_image" ]; then
        in_host docker network create lab-rotate-check >/dev/null 2>&1
        sleep 3
        for n in 1 2 3; do
            in_host docker run --rm --network lab-rotate-check --entrypoint curl "$inner_image" -sk -m 10 -o /dev/null "https://198.51.100.20/?$mark-inner" 2>/dev/null
        done
        in_host docker network rm lab-rotate-check >/dev/null 2>&1
        sleep 1
        from=$(grep "$mark-inner" captures/access.log | grep -o '"src":"198\.51\.100\.[0-9]*"' | sort -u)
        left=$(printf '%s\n' "$from" | grep -c src)
        if [ "$left" -ge 2 ] && ! printf '%s\n' "$from" | grep -q '"198\.51\.100\.5"'; then
            pass "three requests from a container on a new network reached the shop from $left addresses"
        else
            fail "three requests from a container on a new network reached the shop from $left address(es): $(printf '%s' "$from" | tr '\n' ' ')"
        fi
    fi
fi

# The IPv6 way in, when './lab.sh six-up' has set it: the nested host's
# connections to the shop have to arrive from more than one address of one
# /64, those of a container in the nested engine too, and it must still have
# no way out.
if in_host iptables -t nat -S LAB_SIX 2>/dev/null | grep -q DNAT; then
    echo "IPv6"
    mark="six-check-$$"
    for n in 1 2 3; do in_host wget -T 10 -q --no-check-certificate -O /dev/null "https://198.51.100.20/?$mark" 2>/dev/null; done
    if [ -n "$inner_image" ]; then
        in_host docker network create lab-six-check >/dev/null 2>&1
        sleep 3
        for n in 1 2 3; do
            in_host docker run --rm --network lab-six-check --entrypoint curl "$inner_image" -sk -m 10 -o /dev/null "https://198.51.100.20/?$mark-inner" 2>/dev/null
        done
        in_host docker network rm lab-six-check >/dev/null 2>&1
    fi
    sleep 1
    for who in "$mark\"" "$mark-inner"; do
        [ "$who" = "$mark-inner" ] && [ -z "$inner_image" ] && continue
        from=$(grep "$who" captures/access.log | grep -o '"src":"[0-9a-f:.]*"' | sort -u)
        left=$(printf '%s\n' "$from" | grep -c 'fd51:100:0:c002:')
        what="three requests from $([ "$who" = "$mark-inner" ] && echo "a container on a new network" || echo "the nested host")"
        if [ "$left" -ge 2 ] && [ "$left" -eq "$(printf '%s\n' "$from" | grep -c src)" ]; then
            pass "$what reached the shop from $left addresses of fd51:100:0:c002::/64"
        else
            fail "$what reached the shop from: $(printf '%s' "$from" | tr '\n' ' ')"
        fi
    done
    must_fail "and there is still no route to a public address"  in_host wget -T 5 -q -O /dev/null http://1.1.1.1/
fi

echo "Recorder"
if ls captures/lab-*.pcap >/dev/null 2>&1; then pass "packet capture files exist"; else fail "packet capture files exist"; fi
if [ -s captures/access.log ]; then pass "edge access log has entries"; else fail "edge access log has entries"; fi

# The HTTPS request above is a handshake for the sensor to log. Zeek writes
# its logs a few seconds behind the traffic.
echo "Sensor"
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s captures/sensor/ssl.log ] && break; sleep 1; done
if [ -s captures/sensor/ssl.log ]; then pass "sensor has logged a TLS handshake"; else fail "sensor has logged a TLS handshake"; fi

exit "$failed"
