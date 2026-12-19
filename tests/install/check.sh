#!/bin/sh
# Runs inside the image, as root, once before the host is restarted and once
# after. Before: sets nginx and the service up the way the README says, in
# shadow mode first, then takes one address from a finding to a slow and to a
# block. After: checks that the block is still in force, undoes it and stops
# the service.
set -u
fails=0
ok()  { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fails=$((fails + 1)); }
is()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: expected $3, got $2"; fi; }
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
finish() {
    if [ "$fails" -gt 0 ]; then
        echo "== the service's journal"; journalctl -u hlin --no-pager -o cat | tail -n 40
        echo "== audit log"; cat $state/audit.log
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
    id=$(hlin actions --profile $profile | awk -v me="$me" '$2 == "block" && $3 == me {print $1}')
    hlin undo "$id" --profile $profile > /dev/null
    sleep 1
    is "undone, it is served again" "$(status "http://$me/shop/")" 200
    systemctl stop hlin
    is "the service stops with status 0" "$(systemctl show hlin -p ExecMainStatus --value)" 0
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

echo "== nginx"
began=$(date +%s)
hlin nginx-files --dir /etc/nginx/hlin > /dev/null
# 127.0.0.1 stands in for a load balancer that names the visitor in a header.
cat > /etc/nginx/conf.d/hlin.conf <<'HTTP'
set_real_ip_from 127.0.0.1;
real_ip_header X-Forwarded-For;
include /etc/nginx/hlin/http.conf;
HTTP
cat > /etc/nginx/sites-available/default <<'SITE'
server {
    listen 80 default_server;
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
SITE
mkdir -p /var/www/html/shop /var/www/html/api/products /var/www/html/account
for page in index shop/index shop/cart api/products/index account/index; do
    echo "<html><head><title>$page</title></head><body><p>$page</p></body></html>" > /var/www/html/$page.html
done
if nginx -t -q && systemctl reload nginx; then ok "nginx takes the configuration"; else bad "nginx refuses the configuration"; fi
sleep 1     # until then the old workers answer, and they do not write the new log
for round in 1 2 3; do
    for path in / /shop/ /shop/cart.html /api/products/ /account/; do
        curl -s -o /dev/null "http://127.0.0.1$path"
    done
done

mkdir -p $state
hlin canary --access-log /var/log/nginx/hlin.log --secret-file $state/secret \
    --out /etc/nginx/hlin > /dev/null
if nginx -t -q && systemctl reload nginx; then ok "nginx takes the canary files"; else bad "nginx refuses the canary files"; fi
sleep 1
is "the page carries the canary script" "$(curl -s http://127.0.0.1/ | grep -c 'routes\.[0-9a-f]*\.js')" 1
is "so does the compressed page" "$(curl -s --compressed http://127.0.0.1/ | grep -c 'routes\.[0-9a-f]*\.js')" 1

echo "== the service"
cat > $profile <<'PROFILE'
{
  "actions": "shadow",
  "nginx": {
    "map_file": "/etc/nginx/hlin/actors.map",
    "reload": ["sh", "-c", "nginx -t -q && nginx -s reload"]
  }
}
PROFILE
cp /src/deploy/hlin.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable -q --now hlin
sleep 2
is "hlin is running" "$(systemctl is-active hlin)" active
ok "set up in $(( $(date +%s) - began )) s"
pid=$(systemctl show hlin -p MainPID --value)
inside() { nsenter -t "$pid" -m "$@" 2> /dev/null; }
if inside touch $state/probe && ! inside touch /etc/nginx/nginx.conf; then
    ok "the service can write to its own folder and not to nginx's configuration"
else
    bad "the service can write to its own folder and not to nginx's configuration"
fi
rm -f $state/probe

echo "== shadow mode"
curl -s -o /dev/null -A 'Mozilla/5.0 (spa-api-recon)' "http://$me/api/products/"
sleep 3
is "ARTEX's recon User-Agent is recorded as a block" "$(hlin actions --profile $profile | grep -c "block *$me *shadow")" 1
is "and the address is still served" "$(status "http://$me/shop/")" 200

echo "== slow, with actions turned on"
sed -i 's/"shadow"/"on"/' $profile
systemctl restart hlin
sleep 2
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
status -H 'X-Forwarded-For: 203.0.113.11' -A 'Mozilla/5.0 (spa-api-recon)' http://127.0.0.1/api/products/ > /dev/null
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

echo "== a server block left without the include"
sleep 3     # the watcher gives nginx five seconds after a block before it judges
is "the watcher has seen nginx carry out every action so far" \
    "$(journalctl -u hlin --no-pager -o cat | grep -c 'not carrying out')" 0
is "the blocked address is served there" "$(status "http://$me:8081/shop/")" 200
sleep 2
is "and the watcher says that nginx is not carrying the block out" \
    "$(journalctl -u hlin --no-pager -o cat | grep -c "nginx is not carrying out the block of $me: it answered GET /shop/ with status 200")" 1
is "which the audit log has too" "$(grep -c '"not-carried-out"' $state/audit.log)" 1

echo "== files"
is "audit.log is private" "$(stat -c %a $state/audit.log)" 600
is "actions.json is private" "$(stat -c %a $state/actions.json)" 600
is "the secret is private" "$(stat -c %a $state/secret)" 600
is "nginx's workers can read the list of actions" "$(stat -c %a /etc/nginx/hlin/actors.map)" 644
finish
