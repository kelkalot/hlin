# A fresh host with the distribution's own systemd, nginx and Python, and
# hlin installed from this clone the way the README says. dbus is here
# because a host installed the usual way has it and these images do not:
# systemd-run, which confines the agent's commands, reaches systemd over it.
ARG BASE=debian:12-slim
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus nginx nftables logrotate python3 python3-venv curl ca-certificates openssl \
        iproute2 procps \
    && rm -rf /var/lib/apt/lists/*
# Docker's images forbid package scripts to signal services, which would stop
# logrotate from telling nginx to reopen its logs. A real host has no such rule.
RUN rm -f /usr/sbin/policy-rc.d
COPY repo /src
RUN python3 -m venv /opt/hlin \
    && /opt/hlin/bin/pip install --no-cache-dir /src \
    && ln -s /opt/hlin/bin/hlin /usr/local/bin/
COPY check.sh /check.sh
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
