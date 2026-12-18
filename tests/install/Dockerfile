# A fresh host with the distribution's own nginx and Python, and anti-artex
# installed from this clone the way the README says.
ARG BASE=debian:12-slim
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends \
        nginx python3 python3-venv curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY repo /src
RUN python3 -m venv /opt/anti-artex \
    && /opt/anti-artex/bin/pip install --no-cache-dir /src \
    && ln -s /opt/anti-artex/bin/anti-artex /usr/local/bin/anti-artex
COPY check.sh /check.sh
CMD ["sh", "/check.sh"]
