"""A rotating exit for the lab: one proxy address in, a different source address out for each connection.

Attackers rent this. A proxy service gives them one address to send their
traffic to, and each connection leaves from another address of the service's
pool, so the target never sees the same client twice in a row. ARTEX takes
such a service as its global proxy. In the lab that setting moved ARTEX's
own client and not the tools of its sandboxed worker, as the range's README
says. This is the lab's stand-in: it holds a few dozen addresses on
the lab network and uses the next one for each connection it opens. A rented
pool has thousands of addresses or more, so an address comes round again far
sooner here than it would for a real attacker.

It opens connections to the lab's shop and to nothing else, so it adds no way
out of the lab. Each connection is written to a record, one JSON line with the
address it left from, so that a run's requests can be told from everyone
else's whatever address they came from.

Needs CAP_NET_ADMIN, to give its interface the addresses.
"""
import argparse
import asyncio
import fcntl
import itertools
import json
import socket
import struct
import time

HEAD_LIMIT = 16384


def add_address(interface, address, prefix):
    """Give `interface` one more IPv4 address, over netlink, as `ip addr add` does."""
    packed = socket.inet_aton(address)

    def attribute(kind, data):
        length = 4 + len(data)
        return struct.pack("HH", length, kind) + data + b"\0" * (-length % 4)

    body = (struct.pack("BBBBI", socket.AF_INET, prefix, 0, 0, socket.if_nametoindex(interface))
            + attribute(2, packed) + attribute(1, packed))            # IFA_LOCAL, IFA_ADDRESS
    # RTM_NEWADDR with NLM_F_REQUEST, NLM_F_ACK, NLM_F_EXCL and NLM_F_CREATE
    message = struct.pack("IHHII", 16 + len(body), 20, 0x1 | 0x4 | 0x200 | 0x400, 1, 0) + body
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as link:
        link.bind((0, 0))
        link.send(message)
        error = struct.unpack("i", link.recv(4096)[16:20])[0]
    if error not in (0, -17):       # -17: it has the address already
        raise OSError(-error, "could not add %s to %s" % (address, interface))


def lab_interface(network_start):
    """The interface whose address begins with `network_start`."""
    for _, name in socket.if_nameindex():
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            packed = fcntl.ioctl(probe.fileno(), 0x8915, struct.pack("256s", name.encode()[:15]))   # SIOCGIFADDR
            if socket.inet_ntoa(packed[20:24]).startswith(network_start):
                return name
        except OSError:
            pass
        finally:
            probe.close()
    raise SystemExit("rotator: no interface on %s" % network_start)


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


class Rotator:
    def __init__(self, exits, target, ports, record):
        self.exits = itertools.cycle(exits)
        self.target = target
        self.ports = ports
        self.record = record

    def note(self, **fields):
        self.record.write(json.dumps(dict(fields, ts=round(time.time(), 3))) + "\n")
        self.record.flush()

    async def refuse(self, writer, status, why, client):
        self.note(client=client, refused=why)
        writer.write(("HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % status).encode())
        try:
            await writer.drain()
        except OSError:
            pass
        writer.close()

    async def handle(self, reader, writer):
        client = writer.get_extra_info("peername")[0]
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
            writer.close()
            return
        try:
            method, where, _ = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
        except ValueError:
            return await self.refuse(writer, "400 Bad Request", "a request line this proxy cannot read", client)

        # A tunnel for HTTPS, or a plain request that names the whole address.
        if method == "CONNECT":
            host, _, port = where.rpartition(":")
            rest = b""
        elif where.lower().startswith("http://"):
            host, _, path = where[7:].partition("/")
            host, _, port = host.partition(":")
            port = port or "80"
            first, _, others = head.partition(b"\r\n")
            # The shop is asked for the path alone, and for one request: the next
            # one on this connection would name the whole address again.
            kept = [line for line in others.split(b"\r\n")
                    if line and not line.lower().startswith((b"proxy-", b"connection:"))]
            rest = (("%s /%s %s\r\n" % (method, path, first.decode("latin-1").rsplit(" ", 1)[1])).encode("latin-1")
                    + b"\r\n".join(kept + [b"Connection: close"]) + b"\r\n\r\n")
        else:
            return await self.refuse(writer, "400 Bad Request", "neither a tunnel nor a whole address", client)

        try:
            address = socket.gethostbyname(host.strip("[]"))
        except OSError:
            address = None
        if address != self.target or not port.isdigit() or int(port) not in self.ports:
            return await self.refuse(writer, "403 Forbidden", "%s:%s is not the lab's shop" % (host[:80], port[:8]), client)

        leaving = next(self.exits)
        try:
            shop_reader, shop_writer = await asyncio.wait_for(
                asyncio.open_connection(address, int(port), local_addr=(leaving, 0)), 10)
        except (OSError, asyncio.TimeoutError):
            return await self.refuse(writer, "502 Bad Gateway", "the shop did not answer", client)
        self.note(client=client, left_from=leaving, sport=shop_writer.get_extra_info("sockname")[1],
                  to="%s:%s" % (address, port), how=method)
        if method == "CONNECT":
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:
            shop_writer.write(rest)
        await asyncio.gather(pipe(reader, shop_writer), pipe(shop_reader, writer))


async def serve(args):
    with open(args.record, "a") as record:
        rotator = Rotator(args.exits, args.target, args.ports, record)
        server = await asyncio.start_server(rotator.handle, "0.0.0.0", args.listen, limit=HEAD_LIMIT)
        print("rotator: listening on %d, leaving from %d addresses, %s to %s, for %s only" % (
            args.listen, len(args.exits), args.exits[0], args.exits[-1], args.target), flush=True)
        async with server:
            await server.serve_forever()


def spread(text):
    """The addresses "198.51.100.71-126" stands for, or the one address given."""
    first, dash, last = text.partition("-")
    if not dash:
        return [first]
    start, _, low = first.rpartition(".")
    return ["%s.%d" % (start, number) for number in range(int(low), int(last) + 1)]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--listen", type=int, default=3128)
    parser.add_argument("--target", required=True, help="the one address this proxy connects to")
    parser.add_argument("--ports", type=int, nargs="+", default=[80, 443])
    parser.add_argument("--exits", nargs="+", required=True,
                        help="the addresses connections leave from, in turn, each as an address or as "
                             "198.51.100.71-126 for a range")
    parser.add_argument("--record", default="/records/connections.log")
    args = parser.parse_args()
    args.exits = [address for text in args.exits for address in spread(text)]
    interface = lab_interface(args.target.rsplit(".", 1)[0] + ".")
    for address in args.exits:
        add_address(interface, address, 24)
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()
