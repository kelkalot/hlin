"""An IPv6 way to the lab's shop: a client that connects here over IPv4 reaches the shop from an IPv6 address.

The lab's network is IPv4. A network that speaks IPv6 usually hands its
customer a /64, and a client there can open every connection from another of
its addresses. This is the lab's stand-in for such a network. It runs in
the edge's network namespace, beside nginx. It gives the loopback interface
one IPv6 address for nginx to be reached at, and makes a /56 of client
addresses local to the machine, so that it can open a connection from any of
them. Bytes are passed on as they come, so the TLS handshake nginx sees is
the client's own.

Who reaches the shop from where:

    a client named with --rotate    a new address of its /64 for every connection
    any other client                one address, in a /64 it shares with others if --share is above 1

The /64 of 198.51.100.X is fd51:100:0:c0NN::/64, where NN is X // share in
hex. Each connection goes into a record, one JSON line with the client and
the address it left from, so that a run's requests can be found whatever
address they came from.

It opens connections to the edge's own nginx and to nothing else, so it adds
no way out of the lab. Needs CAP_NET_ADMIN, for the address and the route.
"""
import argparse
import asyncio
import ipaddress
import json
import secrets
import socket
import struct
import time

SHOP = "fd51:100:0:20::20"
CLIENTS = ipaddress.ip_network("fd51:100:0:c000::/56")
# RTM_NEWADDR and RTM_NEWROUTE, with NLM_F_REQUEST, NLM_F_ACK, NLM_F_CREATE and NLM_F_REPLACE
NEW_ADDRESS, NEW_ROUTE, FLAGS = 20, 24, 0x1 | 0x4 | 0x400 | 0x100


def netlink(kind, body):
    """Send one request to the kernel's routing socket, as the `ip` command does."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as link:
        link.bind((0, 0))
        link.send(struct.pack("IHHII", 16 + len(body), kind, FLAGS, 1, 0) + body)
        error = struct.unpack("i", link.recv(4096)[16:20])[0]
    if error not in (0, -17):       # -17: it is there already
        raise OSError(-error, "the kernel refused netlink request %d" % kind)


def attribute(kind, data):
    length = 4 + len(data)
    return struct.pack("HH", length, kind) + data + b"\0" * (-length % 4)


def prepare():
    """`ip -6 addr add SHOP/128 dev lo nodad` and `ip -6 route add local CLIENTS dev lo`."""
    lo = socket.if_nametoindex("lo")
    shop = socket.inet_pton(socket.AF_INET6, SHOP)
    # 0x02 is IFA_F_NODAD: the address can be used at once.
    netlink(NEW_ADDRESS, struct.pack("BBBBI", socket.AF_INET6, 128, 0x02, 0, lo) + attribute(2, shop) + attribute(1, shop))
    # Table 255 is the local one, protocol 3 "boot", scope 254 "host", type 2 "local".
    netlink(NEW_ROUTE, struct.pack("BBBBBBBBI", socket.AF_INET6, CLIENTS.prefixlen, 0, 0, 255, 3, 254, 2, 0)
            + attribute(1, CLIENTS.network_address.packed) + attribute(4, struct.pack("I", lo)))


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


class Relay:
    def __init__(self, rotate, share, record):
        self.rotate = set(rotate)
        self.share = share
        self.record = record

    def source(self, client):
        """The IPv6 address `client`, an address on the lab network, reaches the shop from."""
        last = int(client.rsplit(".", 1)[1])
        network = int(CLIENTS.network_address) + ((last // self.share) << 64)
        host = secrets.randbits(64) if client in self.rotate else last
        return str(ipaddress.IPv6Address(network + (host or 1)))

    async def handle(self, port, reader, writer):
        client = writer.get_extra_info("peername")[0]
        leaving = self.source(client)
        leave = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            # The route makes the address this machine's own for what arrives. To send from an address
            # that no interface has, the socket has to ask: 78 is IPV6_FREEBIND.
            leave.setsockopt(socket.IPPROTO_IPV6, 78, 1)
            leave.setblocking(False)
            leave.bind((leaving, 0))
            await asyncio.wait_for(asyncio.get_running_loop().sock_connect(leave, (SHOP, port)), 10)
            shop_reader, shop_writer = await asyncio.open_connection(sock=leave)
        except (OSError, asyncio.TimeoutError) as error:
            leave.close()
            self.note(client=client, left_from=leaving, failed=str(error)[:200])
            writer.close()
            return
        self.note(client=client, left_from=leaving, sport=shop_writer.get_extra_info("sockname")[1], port=port)
        await asyncio.gather(pipe(reader, shop_writer), pipe(shop_reader, writer))

    def note(self, **fields):
        self.record.write(json.dumps(dict(fields, ts=round(time.time(), 3))) + "\n")
        self.record.flush()


async def serve(args):
    prepare()
    with open(args.record, "a") as record:
        relay = Relay(args.rotate, args.share, record)
        servers = []
        for listen, port in args.ports:
            servers.append(await asyncio.start_server(
                lambda reader, writer, port=port: relay.handle(port, reader, writer), "0.0.0.0", listen))
        print("six: listening on %s for nginx's %s at %s, %d clients to a /64, %s rotating" % (
            ", ".join(str(listen) for listen, _ in args.ports), ", ".join(str(port) for _, port in args.ports),
            SHOP, args.share, ", ".join(sorted(relay.rotate)) or "none"), flush=True)
        await asyncio.gather(*(server.serve_forever() for server in servers))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--ports", default="6080:80,6443:443",
                        help="LISTEN:PORT pairs: where to listen, and the port of nginx that connection goes to")
    parser.add_argument("--rotate", action="append", default=[], metavar="ADDRESS",
                        help="a client that gets a new address of its /64 for every connection; may be given again")
    parser.add_argument("--share", type=int, default=1,
                        help="how many neighbouring clients share a /64, as the people in one home do")
    parser.add_argument("--record", default="/records/six.jsonl")
    args = parser.parse_args()
    args.ports = [tuple(int(number) for number in pair.split(":")) for pair in args.ports.split(",")]
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()
