"""Synthetic upstream resolver for the trial and the tests. Never use it for real traffic.

Only documentation names (example.com/net/org) and documentation addresses are served.
"""

from __future__ import annotations

import asyncio
import sys

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset

LONG = " ".join(f'"{"x" * 200}"' for _ in range(12))
# question name -> list of (owner, type, rdata) returned in the answer section
ZONE = {
    "www.example.com": [("www.example.com", "A", "192.0.2.10"), ("www.example.com", "AAAA", "2001:db8::10")],
    "shop.example.com": [("shop.example.com", "A", "192.0.2.20")],
    "app.example.com": [("app.example.com", "CNAME", "edge.example.net"), ("edge.example.net", "A", "192.0.2.30")],
    "edge.example.net": [("edge.example.net", "A", "192.0.2.30")],
    "deep.example.com": [("deep.example.com", "CNAME", "mid.example.net"), ("mid.example.net", "CNAME", "end.example.org"),
                         ("end.example.org", "A", "192.0.2.31")],
    "loop.example.com": [("loop.example.com", "CNAME", "loop2.example.com"), ("loop2.example.com", "CNAME", "loop.example.com")],
    "smuggled.example.com": [("smuggled.example.com", "A", "192.0.2.40"), ("other.example.org", "A", "192.0.2.41")],
    "twocname.example.com": [("twocname.example.com", "CNAME", "edge.example.net"),
                             ("twocname.example.com", "CNAME", "www.example.com")],
    "conflict.example.com": [("conflict.example.com", "CNAME", "www.example.com"), ("conflict.example.com", "A", "192.0.2.42")],
    "x.dname.example.com": [("dname.example.com", "DNAME", "dname.example.net"),
                            ("x.dname.example.com", "CNAME", "x.dname.example.net"), ("x.dname.example.net", "A", "192.0.2.43")],
    "big.example.com": [("big.example.com", "TXT", LONG)],
    "svc.example.com": [("svc.example.com", "HTTPS",
                         '1 . alpn="h2,h3" ipv4hint="192.0.2.50" ipv6hint="2001:db8::50"'), ("svc.example.com", "A", "192.0.2.50")],
    "svcalias.example.com": [("svcalias.example.com", "HTTPS", "0 edge.example.net")],
    "svctarget.example.com": [("svctarget.example.com", "HTTPS", '1 edge.example.net alpn="h2"')],
    "svcmandatory.example.com": [("svcmandatory.example.com", "HTTPS", '1 . mandatory="ipv4hint" ipv4hint="192.0.2.51"')],
}


def answer(wire: bytes) -> dns.message.Message | None:
    query = dns.message.from_wire(wire)
    question = query.question[0]
    name = question.name.to_text(omit_final_dot=True).lower()
    reply = dns.message.make_response(query, recursion_available=True)
    if name.startswith("timeout."):
        return None
    if name.startswith("servfail."):
        reply.set_rcode(dns.rcode.SERVFAIL)
        return reply
    if name not in ZONE:
        reply.set_rcode(dns.rcode.NXDOMAIN)
        return reply
    wanted = dns.rdatatype.to_text(question.rdtype)
    mixed = name.split(".")[0] in ("smuggled", "conflict")
    for owner, rdtype, value in ZONE[name]:
        if rdtype in (wanted, "CNAME", "DNAME") or mixed:
            # force separate RRsets so malformed duplicate CNAMEs survive serialisation
            reply.answer.append(dns.rrset.from_text(owner + ".", 3600, "IN", rdtype,
                                                    value + "." if rdtype in ("CNAME", "DNAME") else
                                                    value.replace("edge.example.net", "edge.example.net.")))
    # Unsolicited extra data that the appliance must never pass on.
    reply.additional.append(dns.rrset.from_text("extra.example.org.", 60, "IN", "A", "192.0.2.99"))
    return reply


class Upstream(asyncio.DatagramProtocol):
    def __init__(self):
        self.seen: list[str] = []
        self.wires: list[bytes] = []

    def _handle(self, wire):
        self.wires.append(wire)
        self.seen.append(dns.message.from_wire(wire).question[0].name.to_text(omit_final_dot=True))
        return answer(wire)

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        reply = self._handle(data)
        if reply is not None:
            wire = reply.to_wire(max_size=65535)
            if len(wire) > 1232:
                reply.answer, reply.additional = [], []
                reply.flags |= dns.flags.TC
                wire = reply.to_wire()
            self.transport.sendto(wire, addr)

    async def tcp(self, reader, writer):
        try:
            wire = await reader.readexactly(int.from_bytes(await reader.readexactly(2)))
            reply = self._handle(wire)
            if reply is not None:
                out = reply.to_wire(max_size=65535)
                writer.write(len(out).to_bytes(2) + out)
                await writer.drain()
        except asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()

    async def start(self, host="127.0.0.1", port=0):
        self.server = await asyncio.start_server(self.tcp, host, port)
        self.port = self.server.sockets[0].getsockname()[1]
        await asyncio.get_running_loop().create_datagram_endpoint(lambda: self, local_addr=(host, self.port))
        return self

    def stop(self):
        self.transport.close()
        self.server.close()


async def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5399
    await Upstream().start("127.0.0.1", port)
    print(f"synthetic upstream on 127.0.0.1:{port}", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
