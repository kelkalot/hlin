#!/bin/sh
# Runs inside the image, as root, once before the host is restarted and once
# after. Before: sets nginx and the service up with `hlin setup` the way the
# README says, in shadow mode first, then takes one address from a finding to
# a slow and to a block, and hands the blocks to the firewall. After: checks
# that the block is still in force, undoes it and stops the service, and then
# removes hlin the way the README says, with a new block in force.
set -u
fails=0
ok()  { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fails=$((fails + 1)); }
is()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: expected $3, got $2"; fi; }
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
finish() {
    if [ "$fails" -gt 0 ]; then
        echo "== the service's journal"; journalctl -u hlin --no-pager -o cat | tail -n 40
        echo "== audit log"; cat $state/audit.log 2> /dev/null
        echo "== nginx's error log"; cat /var/log/nginx/error.log
    fi
    echo "== $fails failed"
    exit "$fails"
}

me=$(hostname -i | awk '{print $1}')    # not loopback, which is protected
state=/var/lib/hlin
profile=$state/profile.json

if [ "${1:-}" = restarted ]; then
    echo "== after a restart of the host"
    is "nginx is running" "$(systemctl is-active nginx)" active
    is "hlin is running" "$(systemctl is-active hlin)" active
    is "the blocked address is still refused" "$(status "http://$me/shop/")" 403
    is "and the firewall has its table again" "$(nft list set inet hlin blocked4 | grep -c "$me")" 1
    id=$(hlin actions --profile $profile | awk -v me="$me" '$2 == "block" && $3 == me {print $1}')
    hlin undo "$id" --profile $profile > /dev/null
    sleep 1
    is "undone, it is served again" "$(status "http://$me/shop/")" 200
    is "and is out of the firewall's table" "$(nft list set inet hlin blocked4 | grep -c "$me")" 0
    left=$(hlin actions --profile $profile | grep -c -E '^ *[0-9]+ ')
    if [ "$left" -ge 2 ]; then ok "$left more actions are open"; else bad "only $left more actions are open"; fi
    is "one command lifts them all" "$(hlin undo --all --profile $profile | grep -c '^action [0-9]* undone: ')" "$left"
    sleep 1
    is "no action is open" "$(hlin actions --profile $profile)" "no open actions"
    is "nginx's list of actions is empty" "$(grep -c -E ' (slow|block);' /etc/nginx/hlin/actors.map)" 0
    is "and so is the firewall's table" "$(nft list table inet hlin | grep -c elements)" 0
    systemctl stop hlin
    is "the service stops with status 0" "$(systemctl show hlin -p ExecMainStatus --value)" 0

    echo "== removing it"
    # With a block in force, in nginx and in the firewall, which is the harder case.
    systemctl start hlin
    sleep 1
    route=$(python3 -c "import json; print(json.load(open('/etc/nginx/hlin/canary.json'))['routes'][0])")
    status "http://$me$route" > /dev/null
    sleep 3
    is "an address is blocked again" "$(status "http://$me/shop/")" 403
    is "and is in the firewall's table" "$(nft list set inet hlin blocked4 | grep -c "$me")" 1
    systemctl disable --now hlin 2> /dev/null
    is "stopping the service lifts nothing: the address is still refused" "$(status "http://$me/shop/")" 403
    is "and is still in the firewall's table" "$(nft list set inet hlin blocked4 | grep -c "$me")" 1
    rm /etc/systemd/system/hlin.service
    systemctl daemon-reload
    nft delete table inet hlin
    # The lines an operator added to the server blocks.
    sed -i -e '/\/etc\/nginx\/hlin\//d' -e '/hlin\.log hlin;/d' /etc/nginx/sites-available/default
    rm /etc/nginx/conf.d/hlin.conf
    if nginx -t 2> /dev/null && nginx -s reload; then
        ok "nginx takes its configuration without hlin's lines"
    else
        bad "nginx does not take its configuration without hlin's lines: $(nginx -t 2>&1 | tail -n 2)"
    fi
    sleep 1
    rm -r /etc/nginx/hlin /var/lib/hlin /opt/hlin
    rm /var/log/nginx/hlin.log* /usr/local/bin/hlin
    is "the address is served again" "$(status "http://$me/shop/")" 200
    is "the page carries no canary script" "$(curl -s http://127.0.0.1/ | grep -c 'routes\.[0-9a-f]*\.js')" 0
    is "a canary route is a path the site does not have" "$(status "http://$me$route")" 404
    is "the firewall has no table of hlin's" "$(nft list tables | grep -c 'inet hlin')" 0
    is "systemd has no such unit" "$(systemctl show hlin -p LoadState --value)" not-found
    is "nginx's configuration names hlin nowhere" "$(grep -rl hlin /etc/nginx | wc -l)" 0
    is "and none of its files is left" "$(ls -d /etc/nginx/hlin /var/lib/hlin /opt/hlin /usr/local/bin/hlin \
        /etc/systemd/system/hlin.service /etc/systemd/system/*/hlin.service /var/log/nginx/hlin.log* 2> /dev/null | wc -l)" 0
    systemctl restart nginx
    is "nginx starts without them" "$(systemctl is-active nginx)" active
    is "and serves the site" "$(status http://127.0.0.1/shop/)" 200
    finish
fi

. /etc/os-release
echo "== $PRETTY_NAME, $(python3 --version), $(nginx -v 2>&1), $(systemctl --version | head -n 1 | cut -d' ' -f1,2)"

echo "== unit tests on this Python"
if (cd /src && python3 -W error::ResourceWarning -W error::DeprecationWarning \
        -m unittest discover -s tests -t . > /tmp/unit.out 2>&1); then
    ok "$(grep '^Ran ' /tmp/unit.out)"
else
    bad "unit tests"; tail -n 30 /tmp/unit.out
fi

echo "== setup"
began=$(date +%s)
hlin setup > /tmp/setup.out 2>&1 || bad "setup's first run failed: $(tail -n 3 /tmp/setup.out)"
is "setup's first run has nginx include hlin's http.conf" "$(cat /etc/nginx/conf.d/hlin.conf)" "include /etc/nginx/hlin/http.conf;"
is "it found the distribution's one server block, and not the ones commented out" \
    "$(grep -c "0 of 1 server blocks include hlin's server.conf" /tmp/setup.out)" 1
is "it names the lines for a server block" "$(grep -c '^ *include /etc/nginx/hlin/server.conf;$' /tmp/setup.out)" 1
is "it starts no service while there is no log" "$(systemctl is-active hlin)" inactive
is "the profile it wrote is in shadow mode" "$(grep -c '"actions": "shadow"' $profile)" 1
# The check plays an attacker with several addresses from 127.0.0.21 on, which
# are this host's own like all of 127.0.0.0/8. So only 127.0.0.1 is protected
# here, and not the whole network as it is by default.
python3 - $profile <<'PROFILE'
import json, sys
profile = json.load(open(sys.argv[1]))
profile["protected"] = ["127.0.0.1/32", "::1/128"]
json.dump(profile, open(sys.argv[1], "w"), indent=2)
PROFILE
# 127.0.0.1 stands in for a load balancer that names the visitor in a header.
cat > /etc/nginx/conf.d/realip.conf <<'HTTP'
set_real_ip_from 127.0.0.1;
real_ip_header X-Forwarded-For;
HTTP
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
    -keyout /etc/nginx/check.key -out /etc/nginx/check.crt 2> /dev/null
cat > /etc/nginx/sites-available/default <<'SITE'
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl default_server;
    ssl_certificate /etc/nginx/check.crt;
    ssl_certificate_key /etc/nginx/check.key;
    root /var/www/html;
    include /etc/nginx/hlin/server.conf;
    access_log /var/log/nginx/access.log;
    access_log /var/log/nginx/hlin.log hlin;
    location / {
        include /etc/nginx/hlin/canary-inject*.conf;
        try_files $uri $uri/ =404;
    }
}
# A second site that was left without the include, as a missed step leaves it.
server {
    listen 8081;
    root /var/www/html;
    access_log /var/log/nginx/hlin.log hlin;
}
# A third site, in front of an application, with its proxy headers set once
# for the server block and none in the location.
server {
    listen 8082;
    include /etc/nginx/hlin/server.conf;
    access_log /var/log/nginx/hlin.log hlin;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header Accept-Encoding "";
    location / {
        include /etc/nginx/hlin/canary-inject*.conf;
        proxy_pass http://127.0.0.1:8083;
    }
}
# The application: a page that names two headers it was sent, compressed for
# whoever asks. nginx passes requests on as HTTP/1.0.
server {
    listen 127.0.0.1:8083;
    gzip on;
    gzip_http_version 1.0;
    gzip_min_length 0;
    gzip_proxied any;
    default_type text/html;
    location / {
        return 200 "<html><head><title>app</title></head><body>host=[$http_host] for=[$http_x_forwarded_for]</body></html>";
    }
}
SITE
mkdir -p /var/www/html/shop /var/www/html/api/products /var/www/html/account
for page in index shop/index shop/cart api/products/index account/index; do
    echo "<html><head><title>$page</title></head><body><p>$page</p></body></html>" > /var/www/html/$page.html
done
hlin setup > /tmp/setup.out 2>&1 || bad "setup's second run failed: $(tail -n 3 /tmp/setup.out)"
is "setup's second run finds the lines in two server blocks of four" \
    "$(grep -c "2 of 4 server blocks include hlin's server.conf" /tmp/setup.out)" 1
is "and starts the service" "$(systemctl is-active hlin)" active
is "which the host starts with" "$(systemctl is-enabled hlin)" enabled
is "its next step is the canary routes" "$(grep -c '^ *hlin canary --access-log /var/log/nginx/hlin.log --secret-file /var/lib/hlin/secret --out /etc/nginx/hlin$' /tmp/setup.out)" 1
sleep 1     # until then the old workers answer, and they do not write the new log
for round in 1 2 3; do
    for path in / /shop/ /shop/cart.html /api/products/ /account/; do
        curl -s -o /dev/null "http://127.0.0.1$path"
    done
done

hlin canary --access-log /var/log/nginx/hlin.log --secret-file $state/secret \
    --out /etc/nginx/hlin > /dev/null
hlin setup > /tmp/setup.out 2>&1 || bad "setup's third run failed: $(tail -n 3 /tmp/setup.out)"
is "setup's third run gives the service the canary routes" \
    "$(grep -c -- '--canary /etc/nginx/hlin/canary.json' /etc/systemd/system/hlin.service)" 1
is "all that is left is to end shadow mode" "$(grep '^  [0-9]\. ' /tmp/setup.out)" \
    "  1. After a few days in shadow mode, read what hlin would have done, and turn actions on:"
sleep 1
is "the page carries the canary script" "$(curl -s http://127.0.0.1/ | grep -c 'routes\.[0-9a-f]*\.js')" 1
is "so does the compressed page" "$(curl -s --compressed http://127.0.0.1/ | grep -c 'routes\.[0-9a-f]*\.js')" 1
# hlin's file for the location used to set a proxy header of its own, and nginx
# then left out the ones set in the server block.
is "an application behind nginx compresses a page when asked" \
    "$(curl -s -o /dev/null -D - -H 'Accept-Encoding: gzip' http://127.0.0.1:8083/ | grep -ci '^content-encoding: gzip')" 1
proxied=$(curl -s --compressed -H 'Host: shop.example' http://127.0.0.1:8082/)
is "its page carries the canary script too, for a visitor who asks for it compressed" \
    "$(echo "$proxied" | grep -c 'routes\.[0-9a-f]*\.js')" 1
is "and it is still sent the headers the server block sets, with the include in the location" \
    "$(echo "$proxied" | grep -o 'host=\[[^]]*\] for=\[[^]]*\]')" "host=[shop.example] for=[127.0.0.1]"

echo "== the service"
sleep 1
is "hlin is running" "$(systemctl is-active hlin)" active
ok "set up in $(( $(date +%s) - began )) s"
pid=$(systemctl show hlin -p MainPID --value)
inside() { nsenter -t "$pid" -m "$@" 2> /dev/null; }
if inside touch $state/probe && ! inside touch /etc/nginx/nginx.conf; then
    ok "the service can write to its own folder and not to nginx's configuration"
else
    bad "the service can write to its own folder and not to nginx's configuration"
fi
# CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH and CAP_FOWNER are bits 0 to 3, CAP_NET_ADMIN is bit 12.
is "of root's capabilities the service keeps five, for files that are not root's and for the firewall" \
    "$(awk '$1 == "CapBnd:" {print $2}' /proc/$pid/status)" 000000000000100f
is "and its system calls go through a filter" "$(awk '$1 == "Seccomp:" {print $2}' /proc/$pid/status)" 2
rm -f $state/probe

echo "== shadow mode"
is "in shadow mode a request with ARTEX's recon User-Agent is answered like any other" \
    "$(status -A 'Mozilla/5.0 (spa-api-recon)' "http://$me/api/products/")" "$(status "http://$me/api/products/")"
sleep 3
is "ARTEX's recon User-Agent is recorded as a block" "$(hlin actions --profile $profile | grep -c "block *$me *shadow")" 1
is "and the address is still served" "$(status "http://$me/shop/")" 200

echo "== slow, with actions turned on"
hlin setup --actions on > /tmp/setup.out 2>&1 || bad "setup --actions on failed: $(tail -n 3 /tmp/setup.out)"
is "setup turns actions on" "$(grep -c 'profile: /var/lib/hlin/profile.json, actions on' /tmp/setup.out)" 1
sleep 1
curl -s -o /dev/null -A 'Fuzz Faster U Fool v2.3.0' "http://$me/api/products/"
sleep 3
is "a stock scanner's User-Agent starts a slow" "$(hlin actions --profile $profile | grep -c "slow *$me *active")" 1
is "the journal has the finding" "$(journalctl -u hlin --no-pager -o cat | grep -c "action 2: slow $me")" 1
began=$(date +%s)
for request in 1 2 3; do curl -s -o /dev/null "http://$me/shop/"; done
took=$(( $(date +%s) - began ))
if [ "$took" -ge 18 ]; then ok "its next three requests took $took s"; else bad "its next three requests took only $took s"; fi
began=$(date +%s)
for request in 1 2 3; do curl -s -o /dev/null http://127.0.0.1/shop/; done
took=$(( $(date +%s) - began ))
if [ "$took" -le 1 ]; then ok "another address is served at once"; else bad "another address waited $took s"; fi

echo "== block, after logrotate has rotated nginx's logs"
logrotate -f /etc/logrotate.d/nginx
sleep 2
is "the log was rotated" "$(ls /var/log/nginx/ | grep -c '^hlin\.log\.1')" 1
route=$(python3 -c "import json; print(json.load(open('/etc/nginx/hlin/canary.json'))['routes'][0])")
# What a browser sends when a page on another site holds an image that points at the route.
steered() {
    status -A 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/161.0.0.0 Safari/537.36' \
        -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Dest: image' -H 'Referer: https://forum.example/thread/5' "$@"
}
is "a canary route answers a browser that a page on another site sent there" "$(steered "http://$me$route")" 401
sleep 3
is "which is noted, with the page" "$(journalctl -u hlin --no-pager -o cat | grep -A1 "$me  NOTE  a page on another site made this visitor's browser ask for a canary route" | grep -c 'sent by https://forum.example/thread/5')" 1
is "and starts no block" "$(hlin actions --profile $profile | grep -c "block *$me *active")" 0
is "a canary route answers" "$(status "http://$me$route")" 401
sleep 3
is "and starts a block" "$(hlin actions --profile $profile | grep -c "block *$me *active")" 1
is "the address is refused" "$(status "http://$me/shop/")" 403
is "another address is not" "$(status http://127.0.0.1/shop/)" 200

echo "== visitors behind a load balancer"
forwarded() { status -H "X-Forwarded-For: $1" "http://127.0.0.1$2"; }
is "a canary route answers a forwarded visitor" "$(forwarded 203.0.113.9 "$route")" 401
sleep 3
is "which starts a block for the visitor's own address" "$(hlin actions --profile $profile | grep -c "block *203.0.113.9 *active")" 1
is "that visitor is refused" "$(forwarded 203.0.113.9 /shop/)" 403
is "another visitor behind the same load balancer is not" "$(forwarded 203.0.113.10 /shop/)" 200
is "with actions on nginx refuses ARTEX's recon User-Agent itself, on the first request" \
    "$(status -H 'X-Forwarded-For: 203.0.113.11' -A 'Mozilla/5.0 (spa-api-recon)' http://127.0.0.1/api/products/)" 403
is "a protected address is served with that User-Agent all the same" \
    "$(status -A 'Mozilla/5.0 (spa-api-recon)' http://127.0.0.1/shop/)" 200
sleep 3
is "ARTEX's recon User-Agent starts a block" "$(hlin actions --profile $profile | grep -c "block *203.0.113.11 *active")" 1
is "and that address is refused" "$(forwarded 203.0.113.11 /shop/)" 403
# The script the canary script lists and no page loads, which needs no sign-in to fetch.
chunk=$(python3 -c "import json; print(json.load(open('/etc/nginx/hlin/canary.json'))['chunks'][0])")
is "the canary script lists a script that nothing loads" \
    "$(curl -s "http://127.0.0.1$(python3 -c "import json; print(json.load(open('/etc/nginx/hlin/canary.json'))['script_path'])")" | grep -c "$(basename "$chunk" .js | cut -d. -f2)")" 1
is "nginx answers for it, as a script" \
    "$(curl -s -o /dev/null -w '%{http_code} %{content_type}' -H 'X-Forwarded-For: 203.0.113.12' "http://127.0.0.1$chunk")" "200 application/javascript"
sleep 3
is "and asking for it starts a block" "$(hlin actions --profile $profile | grep -c "block *203.0.113.12 *active")" 1
for word in admin archive config console debug docs health login old phpinfo.php server-status setup status test wp-login.php; do
    forwarded 203.0.113.20 "/$word" > /dev/null
done
sleep 3
is "fifteen guesses at paths the site does not have are found" \
    "$(journalctl -u hlin --no-pager -o cat | grep -c '203.0.113.20  MEDIUM  asked for 15 different paths within a minute and was told that none exists')" 1
is "and lead to no action" "$(hlin actions --all --profile $profile | grep -c '203.0.113.20')" 0
is "the watcher read every line of the log" "$(journalctl -u hlin --no-pager -o cat | grep -c 'could not be read')" 0

echo "== an attacker that changes address"
# Over TLS, each from an address of its own, with curl. 127.0.0.40 is a
# visitor that came with curl an hour ago: the log logrotate put away gets a
# line for it, which also makes the log old enough to know regulars by.
from() { src=$1; shift; status -k --interface "$src" "$@"; }
from 127.0.0.40 https://127.0.0.1/shop/ > /dev/null
sleep 1
offered=$(python3 -c "
import json
for line in open('/var/log/nginx/hlin.log'):
    entry = json.loads(line)
    if entry['src'] == '127.0.0.40':
        print(entry['ciphers'])" | tail -n 1)
if [ -n "$offered" ]; then ok "the log has the ciphers curl offered"; else bad "the log has no ciphers for a request over TLS"; fi
is "and none for a visitor behind the load balancer, whose handshake nginx never saw" \
    "$(status -k -H 'X-Forwarded-For: 203.0.113.30' https://127.0.0.1/shop/ > /dev/null; sleep 1
       grep '"src":"203.0.113.30"' /var/log/nginx/hlin.log | tail -n 1 | grep -c '"ciphers":""')" 1
earlier="{\"ts\":$(( $(date +%s) - 3600 )).000,\"src\":\"127.0.0.40\",\"ciphers\":\"$offered\"}"
{ echo "$earlier"; cat /var/log/nginx/hlin.log.1; } > /tmp/earlier.log
cat /tmp/earlier.log > /var/log/nginx/hlin.log.1
for last in 21 22 23; do
    from 127.0.0.$last -A 'Mozilla/5.0 (spa-api-recon)' https://127.0.0.1/api/products/ > /dev/null
done
sleep 3
is "each of three addresses with ARTEX's recon User-Agent is blocked" \
    "$(hlin actions --profile $profile | grep -c 'block *127\.0\.0\.2[123] *active')" 3
is "and the TLS client they share is refused" "$(hlin actions --profile $profile | grep -c 'block *client-[0-9a-f]* *active')" 1
is "from an address that has done nothing, that client is refused" "$(from 127.0.0.50 https://127.0.0.1/shop/)" 403
is "the same address is served when it comes without TLS" "$(from 127.0.0.50 http://127.0.0.1/shop/)" 200
is "an address that used the client an hour before is served" "$(from 127.0.0.40 https://127.0.0.1/shop/)" 200
is "and so is a protected address" "$(status -k https://127.0.0.1/shop/)" 200
status -k --interface 127.0.0.51 -A 'Mozilla/5.0 (spa-api-recon)' https://127.0.0.1/api/products/ > /dev/null
sleep 3
is "a fourth address with that client gets no block of its own" "$(hlin actions --profile $profile | grep -c '127\.0\.0\.51')" 0
is "the journal says which action keeps it out" \
    "$(journalctl -u hlin --no-pager -o cat | grep -c 'no action of its own: it comes with client-[0-9a-f]*, which action [0-9]* refuses')" 1
# The attacker's next tool: another list of ciphers, from three more addresses, and nothing else about it.
other='--ciphers ECDHE-RSA-AES128-GCM-SHA256 --tls13-ciphers TLS_AES_128_GCM_SHA256'
is "another TLS client is served while it comes from one new address" "$(from 127.0.0.60 $other https://127.0.0.1/shop/)" 200
for last in 61 62; do from 127.0.0.$last $other https://127.0.0.1/shop/ > /dev/null; done
sleep 3
is "from three new addresses within a minute it is refused too" \
    "$(hlin actions --profile $profile | grep -c 'block *client-[0-9a-f]* *active.*another-client')" 1
is "and a fourth address with it is refused" "$(from 127.0.0.63 $other https://127.0.0.1/shop/)" 403
for id in $(hlin actions --profile $profile | awk '$2 == "block" && $3 ~ /^client-/ {print $1}'); do
    hlin undo "$id" --profile $profile > /dev/null
done
sleep 1
is "undone, the first client is served again" "$(from 127.0.0.50 https://127.0.0.1/shop/)" 200
is "and so is the second" "$(from 127.0.0.63 $other https://127.0.0.1/shop/)" 200

echo "== a server block left without the include"
sleep 3     # the watcher gives nginx five seconds after a block before it judges
is "the watcher has seen nginx carry out every action so far" \
    "$(journalctl -u hlin --no-pager -o cat | grep -c 'not carrying out')" 0
is "the blocked address is served there" "$(status "http://$me:8081/shop/")" 200
sleep 2
is "and the watcher says that nginx is not carrying the block out" \
    "$(journalctl -u hlin --no-pager -o cat | grep -c "nginx is not carrying out the block of $me: it answered GET /shop/ with status 200")" 1
is "which the audit log has too" "$(grep -c '"not-carried-out"' $state/audit.log)" 1

echo "== the firewall"
hlin setup --firewall > /tmp/setup.out 2>&1 || bad "setup --firewall failed: $(tail -n 3 /tmp/setup.out)"
sleep 2
is "the service is running again" "$(systemctl is-active hlin)" active
is "from inside its sandbox it has loaded the table, with the blocked address" \
    "$(nft list set inet hlin blocked4 | grep -c "$me")" 1
is "the service has had nothing to say against the firewall" \
    "$(journalctl -u hlin --no-pager -o cat | grep -c 'could not hand the actions over')" 0

echo "== the firewall, against another machine"
# Two more machines, made of network namespaces: an outsider that gets itself
# blocked, and a container behind this host that the outsider reaches through
# it. Until here the blocked address was this host's own, which shows that the
# table is loaded and not that it drops anything.
sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
ip netns add outsider
ip netns add inside
ip link add out0 type veth peer name out1 netns outsider
ip link add in0 type veth peer name in1 netns inside
ip addr add 192.0.2.1/24 dev out0
ip -6 addr add fd00:1::1/64 dev out0 nodad
ip -6 addr add fd00:2::1/64 dev out0 nodad
ip link set out0 up
ip -n outsider link set lo up
ip -n outsider addr add 192.0.2.2/24 dev out1
ip -n outsider -6 addr add fd00:1::2/64 dev out1 nodad
# Two more addresses for it: one in the same /64, and one in a /64 of its own.
ip -n outsider -6 addr add fd00:1::3/64 dev out1 nodad
ip -n outsider -6 addr add fd00:2::2/64 dev out1 nodad
ip -n outsider -6 addr add fd00:2::3/64 dev out1 nodad
ip -n outsider link set out1 up
ip -n outsider route add default via 192.0.2.1
ip addr add 10.9.0.1/24 dev in0
ip link set in0 up
ip -n inside link set lo up
ip -n inside addr add 10.9.0.2/24 dev in1
ip -n inside link set in1 up
ip -n inside route add default via 10.9.0.1
ip netns exec inside python3 -m http.server 8090 --bind 10.9.0.2 > /dev/null 2>&1 &
sleep 2
# 000 is curl's word for no answer within four seconds.
outsider() { ip netns exec outsider curl -s -g -o /dev/null -m 4 -w '%{http_code}' "$@"; }
is "another machine is served by this host" "$(outsider http://192.0.2.1/shop/)" 200
is "and over IPv6" "$(outsider 'http://[fd00:1::1]/shop/')" 200
is "and reaches the container behind this host" "$(outsider http://10.9.0.2:8090/)" 200
outsider "http://192.0.2.1$route" > /dev/null
outsider "http://[fd00:1::1]$route" > /dev/null
sleep 3
is "a canary route asked for from each of its addresses blocks both" \
    "$(hlin actions --profile $profile | grep -c -E 'block +(192\.0\.2\.2|fd00:1::/64) +active')" 2
is "the table has the /64 its IPv6 address is in" "$(nft list set inet hlin blocked6 | grep -c 'fd00:1::/64')" 1
is "this host no longer answers it, where nginx alone would answer 403" "$(outsider http://192.0.2.1/shop/)" 000
is "nor over IPv6" "$(outsider 'http://[fd00:1::1]/shop/')" 000
is "nor from another address of that /64" "$(outsider --interface fd00:1::3 'http://[fd00:1::1]/shop/')" 000
is "from an address in another /64 it is served" "$(outsider --interface fd00:2::2 'http://[fd00:2::1]/shop/')" 200
is "and what it sends to the container behind this host is not passed on" "$(outsider http://10.9.0.2:8090/)" 000
is "the container still answers this host" "$(status -m 4 http://10.9.0.2:8090/)" 200
# A slow of an IPv6 client is one queue for its /64: the request after the
# first waits ten seconds, whichever address of the /64 sends it.
outsider --interface fd00:2::2 -A 'Fuzz Faster U Fool v2.3.0' 'http://[fd00:2::1]/api/products/' > /dev/null
sleep 3
is "a stock scanner's User-Agent from an IPv6 address starts a slow of its /64" \
    "$(hlin actions --profile $profile | grep -c 'slow *fd00:2::/64 *active')" 1
sleep 2     # until nginx's new workers answer
ip netns exec outsider curl -s -g -o /dev/null -m 30 --interface fd00:2::2 'http://[fd00:2::1]/shop/'
began=$(date +%s)
ip netns exec outsider curl -s -g -o /dev/null -m 30 --interface fd00:2::3 'http://[fd00:2::1]/shop/'
took=$(( $(date +%s) - began ))
if [ "$took" -ge 8 ]; then
    ok "a request from another address of the slowed /64 waited $took s behind the first"
else
    bad "a request from another address of the slowed /64 waited only $took s"
fi

echo "== a request written byte by byte"
# What ARTEX's RawHTTP tool sent in the range: a request with a body that its
# headers do not count. nginx answers the request and reads the body as a
# second one on the connection. The other machine gets a third address for
# it, since its first is blocked by now.
ip -n outsider addr add 192.0.2.3/24 dev out1
ip netns exec outsider python3 - << 'EOF'
import socket

with socket.create_connection(("192.0.2.1", 80), timeout=5, source_address=("192.0.2.3", 0)) as connection:
    connection.sendall(b"GET /shop/ HTTP/1.1\r\nHost: 192.0.2.1\r\nContent-Type: application/json\r\n\r\n"
                       b'{"email":"nobody@shop.example","password":"wrong"}')
    connection.settimeout(3)
    try:
        while connection.recv(65536):
            pass
    except socket.timeout:
        pass
EOF
sleep 3
is "nginx logs the body as a request of its own with no request line, the second on its connection" \
    "$(grep -c '"src":"192.0.2.3".*"method":"".*"status":"400".*"conn_reqs":2}' /var/log/nginx/hlin.log)" 1
is "and the journal has a finding for it" \
    "$(journalctl -u hlin --no-pager -o cat | grep -c '192\.0\.2\.3  MEDIUM  left bytes on a connection')" 1

echo "== the agent, confined by systemd"
# No model answers at this address. What is checked is the sandbox: setup
# tries it, a module runs in it, and a task of the agent's needs it before it
# asks its model anything.
hlin setup --agent-api http://127.0.0.1:9/v1 --agent-model none > /tmp/agent.out 2>&1 \
    || bad "setup with an agent failed: $(tail -n 3 /tmp/agent.out)"
is "setup gives the agent a sandbox and finds that it confines a command" \
    "$(grep -c '^agent: none at http://127.0.0.1:9/v1, each of its commands confined to its own folder by systemd$' /tmp/agent.out)" 1
is "and names the command that has the agent draft the file about the site" \
    "$(grep -c "^        hlin survey --profile $profile --access-log /var/log/nginx/hlin.log$" /tmp/agent.out)" 1
mkdir -p -m 700 $state/agent/check
box() {
    /opt/hlin/bin/python3 - $profile "$1" <<'BOX'
import json, sys
from hlin import agent
words = json.load(open(sys.argv[1]))["agent"]["shell"]
ended, said = agent.Shell(words, "/var/lib/hlin/agent/check").run(sys.argv[2], 5)
print(" ".join(said.split()) + ("" if ended == 0 else " [%s]" % ended))
BOX
}
is "a command of the agent's runs in its folder" "$(box 'pwd; echo made > made; ls')" "/work made"
is "and what it writes is in that folder on the host" "$(cat $state/agent/check/made)" made
is "it finds neither hlin's folder nor nginx's configuration" "$(box 'ls /var/lib/hlin /etc/nginx 2> /dev/null | wc -l')" 0
is "nor a process of the host's" "$(box 'test -e /proc/1/cmdline && echo seen || echo hidden')" hidden
is "it cannot write outside its folder" "$(box '(echo x > /usr/x) 2> /dev/null || echo refused')" refused
is "it has no network: nginx on this host does not answer it" "$(box 'python3 -c "
import socket
try:
    socket.create_connection((\"127.0.0.1\", 80), 2)
    print(\"answered\")
except OSError:
    print(\"none\")"')" none
is "it has Python and hlin" "$(box 'command -v python3; command -v hlin')" "/opt/hlin/bin/python3 /opt/hlin/bin/hlin"
is "its status comes back" "$(box 'exit 7')" " [7]"
started=$(date +%s)
case "$(box 'trap "" TERM; sleep 30; echo survived')" in
    *survived*) bad "a command that ignores a signal outlived its 5 seconds" ;;
    *) if [ $(( $(date +%s) - started )) -le 10 ]; then ok "a command that ignores a signal is ended when its 5 seconds are up"
       else bad "a command over its 5 seconds was ended after $(( $(date +%s) - started ))"; fi ;;
esac
box 'sleep 300 & echo left' > /dev/null
sleep 3
is "and what a command left running is gone with it" "$(pgrep -c -x sleep)" 0
rm -r $state/agent/check
# The survey lays its task out as any other: a week of the log, then a command in the sandbox, then the model.
hlin survey --profile $profile --access-log /var/log/nginx/hlin.log > /tmp/survey.out 2>&1
is "the survey of the site gets as far as its model, which is not there" \
    "$(grep -c "^stopped: the model's API could not be reached" /tmp/survey.out)" 1
is "and leaves no draft" "$(ls $state | grep -c '^site')" 0

cat > /tmp/asks-for-old-site.py <<'MODULE'
"""Asks for a path under /old-site-check/, which this site does not have."""


def look(requests):
    if any(request["uri"].startswith("/old-site-check/") for request in requests):
        return "asked for a path under /old-site-check/"
MODULE
status --interface 127.0.0.71 http://127.0.0.1/old-site-check/index.php > /dev/null
sleep 1
hlin modules --profile $profile --try /tmp/asks-for-old-site.py --access-log /var/log/nginx/hlin.log > /tmp/module.out 2>&1
is "a module tried in the sandbox names the address that did what it looks for" \
    "$(grep -c '^  127.0.0.71  at .* UTC  asked for a path under /old-site-check/$' /tmp/module.out)" 1
is "and no other" "$(grep -c ' and names 1$' /tmp/module.out)" 1
mkdir -p -m 700 $state/modules
install -m 600 /tmp/asks-for-old-site.py $state/modules/asks-for-old-site.py
status --interface 127.0.0.72 http://127.0.0.1/old-site-check/index.php > /dev/null
journal() { journalctl -u hlin --no-pager -o cat; }
for try in $(seq 60); do
    if journal | grep -q "^the agent looked into 127.0.0.72: "; then break; fi
    sleep 1
done
is "installed, it is run by the service, which names the next address that does it" \
    "$(journal | grep -c '  127.0.0.72  MEDIUM  the module asks-for-old-site named this address: asked for a path')" 1
is "hlin modules counts the address" "$(hlin modules --profile $profile | grep -c 'has named 1 addresses')" 1
# The task's first step is a command in the sandbox, and only then does it ask the model.
is "the service sets the agent on that address, and the task gets as far as its model, which is not there" \
    "$(journal | grep -c "^the agent looked into 127.0.0.72: stopped: the model's API could not be reached")" 1
# The rest of the check, and the one after the restart, run without an agent as before.
python3 - $profile <<'PROFILE'
import json, sys
profile = json.load(open(sys.argv[1]))
del profile["agent"]
json.dump(profile, open(sys.argv[1], "w"), indent=2)
PROFILE
rm -r $state/modules
hlin setup > /dev/null 2>&1
sleep 1
is "without the section the service runs on" "$(systemctl is-active hlin)" active

echo "== files"
is "audit.log is private" "$(stat -c %a $state/audit.log)" 600
is "actions.json is private" "$(stat -c %a $state/actions.json)" 600
is "the secret is private" "$(stat -c %a $state/secret)" 600
is "nginx's workers can read the list of actions" "$(stat -c %a /etc/nginx/hlin/actors.map)" 644
is "and the list of refused clients" "$(stat -c %a /etc/nginx/hlin/clients.map)" 644
finish
