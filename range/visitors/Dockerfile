# Honest visitors that are no browser: a crawler, a link checker, an API
# client and an assistant with a fetch tool. The first two are the tools
# people run; the other two are scripts in this folder.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
RUN pip install --no-cache-dir Scrapy==2.20.0 LinkChecker==10.6.0 requests==2.34.2
COPY crawl.py client.py asker.py linkcheckerrc /visitors/
WORKDIR /tmp
