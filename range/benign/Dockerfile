# A real browser for the benign shoppers. The image carries the browsers; the
# Python package that drives them has to match its version.
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2
RUN pip install --no-cache-dir --break-system-packages playwright==1.66.1
# GNU Wget, for './lab.sh mirror': an honest tool that fetches the shop's scripts.
RUN apt-get update && apt-get install -y --no-install-recommends wget && rm -rf /var/lib/apt/lists/*
COPY shopper.py /shopper.py
ENTRYPOINT ["python3", "/shopper.py"]
