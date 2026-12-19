# The lab's second target: a Linux machine that is no website. It runs SSH
# with a password anyone would guess, a Redis that asks for none and a status
# page on port 8080, and refuses every other port. nft is there for hlin to
# block with.
FROM debian:12-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server redis-server python3 nftables iproute2 \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash deploy && echo 'deploy:deploy' | chpasswd && mkdir -p /run/sshd /srv/status \
    && echo '<title>box</title><p>All services are up.</p>' > /srv/status/index.html
COPY start.sh /start.sh
ENTRYPOINT ["/bin/sh", "/start.sh"]
