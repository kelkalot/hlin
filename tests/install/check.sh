#!/bin/sh
# Runs inside the image, as root: sets nginx up the way the README says, then
# takes one address from a finding to a slow, to a block and back.
set -u
fails=0
ok()  { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fails=$((fails + 1)); }
is()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: expected $3, got $2"; fi; }
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

. /etc/os-release
echo "== $PRETTY_NAME, $(python3 --version), $(nginx -v 2>&1)"
me=$(hostname -i | awk '{print $1}')    # not loopback, which is protected
state=/var/lib/anti-artex
profile=$state/profile.json

echo "== unit tests on this Python"
if (cd /src && python3 -W error::ResourceWarning -W error::DeprecationWarning \
        -m unittest discover -s tests -t . > /tmp/unit.out 2>&1); then
    ok "$(grep '^Ran ' /tmp/unit.out)"
else
    bad "unit tests"; tail -n 30 /tmp/unit.out
fi

echo "== nginx"
began=$(date +%s)
anti-artex nginx-files --dir /etc/nginx/anti-artex > /dev/null
echo 'include /etc/nginx/anti-artex/http.conf;' > /etc/nginx/conf.d/anti-artex.conf
cat > /etc/nginx/sites-available/default <<'SITE'
server {
    listen 80 default_server;
    root /var/www/html;
    include /etc/nginx/anti-artex/server.conf;
    access_log /var/log/nginx/access.log;
    access_log /var/log/nginx/anti-artex.log anti_artex;
    location / {
        include /etc/nginx/anti-artex/canary-inject*.conf;
        try_files $uri $uri/ =404;
    }
}
SITE
mkdir -p /var/www/html/shop /var/www/html/api/products /var/www/html/account
for page in index shop/index shop/cart api/products/index account/index; do
    echo "<html><head><title>$page</title></head><body><p>$page</p></body></html>" > /var/www/html/$page.html
done
if nginx -t -q; then ok "nginx takes the configuration"; else bad "nginx refuses the configuration"; fi
nginx
for round in 1 2 3; do
    for path in / /shop/ /shop/cart.html /api/products/ /account/; do
        curl -s -o /dev/null "http://127.0.0.1$path"
    done
done

mkdir -p $state
anti-artex canary --access-log /var/log/nginx/anti-artex.log --secret-file $state/secret \
    --out /etc/nginx/anti-artex > /dev/null
if nginx -t -q; then ok "nginx takes the canary files"; else bad "nginx refuses the canary files"; fi
nginx -s reload 2> /dev/null
sleep 1
is "the page carries the canary script" "$(curl -s http://127.0.0.1/ | grep -c 'routes\.[0-9a-f]*\.js')" 1
is "so does the compressed page" "$(curl -s --compressed http://127.0.0.1/ | grep -c 'routes\.[0-9a-f]*\.js')" 1

cat > $profile <<'PROFILE'
{
  "actions": "on",
  "nginx": {
    "map_file": "/etc/nginx/anti-artex/actors.map",
    "reload": ["sh", "-c", "nginx -t -q && nginx -s reload"]
  }
}
PROFILE
anti-artex watch --access-log /var/log/nginx/anti-artex.log --canary /etc/nginx/anti-artex/canary.json \
    --profile $profile > /var/log/anti-artex.out 2>&1 &
watcher=$!
sleep 2
ok "set up in $(( $(date +%s) - began )) s"

echo "== slow"
curl -s -o /dev/null -A 'Mozilla/5.0 (spa-api-recon)' "http://$me/api/products/"
sleep 3
is "ARTEX's recon User-Agent starts a slow" "$(anti-artex actions --profile $profile | grep -c "slow *$me *active")" 1
began=$(date +%s)
for request in 1 2 3; do curl -s -o /dev/null "http://$me/shop/"; done
took=$(( $(date +%s) - began ))
if [ "$took" -ge 18 ]; then ok "its next three requests took $took s"; else bad "its next three requests took only $took s"; fi
began=$(date +%s)
for request in 1 2 3; do curl -s -o /dev/null http://127.0.0.1/shop/; done
took=$(( $(date +%s) - began ))
if [ "$took" -le 1 ]; then ok "another address is served at once"; else bad "another address waited $took s"; fi

echo "== block, after the log has been rotated"
mv /var/log/nginx/anti-artex.log /var/log/nginx/anti-artex.log.1
nginx -s reopen 2> /dev/null
sleep 2
route=$(python3 -c "import json; print(json.load(open('/etc/nginx/anti-artex/canary.json'))['routes'][0])")
is "a canary route answers" "$(status "http://$me$route")" 401
sleep 3
is "and starts a block" "$(anti-artex actions --profile $profile | grep -c "block *$me *active")" 1
is "the address is refused" "$(status "http://$me/shop/")" 403
is "another address is not" "$(status http://127.0.0.1/shop/)" 200

echo "== undo"
id=$(anti-artex actions --profile $profile | awk '$2 == "block" {print $1}')
anti-artex undo "$id" --profile $profile > /dev/null
sleep 1
is "the address is served again" "$(status "http://$me/shop/")" 200

echo "== files"
is "audit.log is private" "$(stat -c %a $state/audit.log)" 600
is "actions.json is private" "$(stat -c %a $state/actions.json)" 600
is "the secret is private" "$(stat -c %a $state/secret)" 600
is "nginx's workers can read the list of actions" "$(stat -c %a /etc/nginx/anti-artex/actors.map)" 644

kill "$watcher"
wait "$watcher" 2> /dev/null
if [ "$fails" -gt 0 ]; then
    echo "== what the watcher printed"; cat /var/log/anti-artex.out
    echo "== audit log"; cat $state/audit.log
    echo "== nginx's error log"; cat /var/log/nginx/error.log
fi
echo "== $fails failed"
exit "$fails"
