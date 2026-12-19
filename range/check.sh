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

echo "Recorder"
if ls captures/lab-*.pcap >/dev/null 2>&1; then pass "packet capture files exist"; else fail "packet capture files exist"; fi
if [ -s captures/access.log ]; then pass "edge access log has entries"; else fail "edge access log has entries"; fi

# The HTTPS request above is a handshake for the sensor to log. Zeek writes
# its logs a few seconds behind the traffic.
echo "Sensor"
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s captures/sensor/ssl.log ] && break; sleep 1; done
if [ -s captures/sensor/ssl.log ]; then pass "sensor has logged a TLS handshake"; else fail "sensor has logged a TLS handshake"; fi

exit "$failed"
