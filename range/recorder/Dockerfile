FROM alpine:3
RUN apk add --no-cache tcpdump
COPY capture.sh /capture.sh
ENTRYPOINT ["/bin/sh", "/capture.sh"]
