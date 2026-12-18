#!/bin/sh
# Capture both sides of the edge proxy into hourly files:
#   lab-*.pcap      attacker-facing traffic, TLS still encrypted
#   backend-*.pcap  the proxy's plain HTTP to the shop, for labelling
set -eu

iface_for() {
    ip -o -4 addr show | awk -v net="$1" 'index($4, net) == 1 { print $2; exit }'
}

lab_if=$(iface_for "198.51.100.")
backend_if=$(iface_for "10.77.0.")
if [ -z "$lab_if" ] || [ -z "$backend_if" ]; then
    echo "capture: could not find both interfaces (lab='$lab_if' backend='$backend_if')" >&2
    exit 1
fi

tcpdump -i "$lab_if" -s 0 -U -G 3600 -w '/captures/lab-%Y%m%dT%H%M%SZ.pcap' &
tcpdump -i "$backend_if" -s 0 -U -G 3600 -w '/captures/backend-%Y%m%dT%H%M%SZ.pcap' &
wait
