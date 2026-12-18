# A fresh host with the distribution's own systemd, nginx and Python, and
# anti-artex installed from this clone the way the README says.
ARG BASE=debian:12-slim
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends \
        systemd systemd-sysv nginx logrotate python3 python3-venv curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Docker's images forbid package scripts to signal services, which would stop
# logrotate from telling nginx to reopen its logs. A real host has no such rule.
RUN rm -f /usr/sbin/policy-rc.d
COPY repo /src
RUN python3 -m venv /opt/anti-artex \
    && /opt/anti-artex/bin/pip install --no-cache-dir /src \
    && ln -s /opt/anti-artex/bin/anti-artex /usr/local/bin/
COPY check.sh /check.sh
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
