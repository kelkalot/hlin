# Zeek with the JA4 fingerprinting package.
#
# The package compiles a plugin, so it is built in a first stage that has a
# compiler and the result is copied into a clean Zeek image.
FROM zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366 AS build
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends cmake make g++ libpcap-dev libssl-dev zlib1g-dev >/dev/null \
 && zkg install --force --skiptests --version v1.1.0 zeek/foxio/ja4

FROM zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366
COPY --from=build /usr/local/zeek /usr/local/zeek
COPY anti-artex.zeek /usr/local/zeek/share/zeek/site/anti-artex.zeek
WORKDIR /logs
