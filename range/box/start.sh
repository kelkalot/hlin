#!/bin/sh
# SSH on 22, Redis on 6379 for anyone who connects, and a page on 8080.
set -e
/usr/sbin/sshd
redis-server --bind 0.0.0.0 --protected-mode no --daemonize yes --logfile /var/log/redis.log
cd /srv/status
exec python3 -m http.server 8080
