# Sensor

Zeek 9.0.2 with the [JA4 package](https://github.com/FoxIO-LLC/ja4) at v1.1.0. It turns packets into JSON logs: `conn.log` has one record per connection, and `ssl.log` has one per TLS handshake with the client's fingerprint in the `ja4` field. A `uid` field ties the two together. Hlín reads its handshake check from `ssl.log` and its port-scan check from `conn.log`.

```bash
docker build -t hlin-sensor sensor
```

The build compiles the package's plugin, so it needs the internet and a couple of minutes. The image is 820 MB, about 100 MB more than the Zeek image it starts from.

## On a capture file

```bash
docker run --rm -v /path/to/captures:/pcap:ro -v "$PWD/logs:/logs" \
    hlin-sensor zeek -C -r /pcap/file.pcap hlin
```

## Live on an interface

```bash
docker run --rm --network host --cap-add NET_ADMIN --cap-add NET_RAW -v "$PWD/logs:/logs" \
    hlin-sensor zeek -C -i eth0 hlin Log::default_rotation_interval=1day
```

`--network host` is for a Linux host. The test range runs the same image as its `sensor` service, in the edge proxy's network namespace.

The last argument has Zeek start new log files each day and rename the old ones to names like `ssl.2026-12-18-19-05-13.log`. Without it a sensor that runs for months writes one file for ever. `hlin watch` follows `ssl.log` across the renaming, and reads `conn.log` with the same code. Deleting old files is left to you.

Zeek writes a connection to `conn.log` when it is over, and one that was refused or never answered five seconds after that. A port scan therefore reaches Hlín about five seconds after it began.

`-C` tells Zeek to accept packets whose checksums look wrong. A capture taken on the machine that sends or receives the traffic has many of those, because the network card fills the checksum in after the capture point.

## Which fingerprints are on

Only JA4, the TLS client fingerprint, which is BSD-licensed. The package's other methods (JA4S, JA4H, JA4L, JA4T and the rest) are under the FoxIO License 1.1, which does not cover hosted or managed services. `hlin.zeek` switches them off, so their columns stay empty and nothing in Hlín can come to depend on them.

## What has been tested

Both commands, in the test range on an Apple Silicon Mac. The capture-file run read a 1.5 MB lab capture. The live run sat beside the edge during an ARTEX attack and logged each of ARTEX's handshakes as it happened.

On 2026-12-19 a second sensor ran in the network namespace of the range's machine with no website and logged the 1,024 connections of ARTEX's port scan there.

It has not been tested under load, and it has not been run on a Linux host's own interface. The renaming was checked on a capture file with a ten-minute interval, not over a real day.
