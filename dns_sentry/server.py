"""Asyncio DNS forwarder: UDP and TCP listeners, cache, and upstream failover."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import secrets
import time
from collections import OrderedDict
from collections.abc import Callable

from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord

from .config import Config
from .policy import Decision, Policy
from .store import Store

log = logging.getLogger(__name__)

BLOCK_TTL = 60
UDP_LIMIT = 1232
MAX_IN_FLIGHT = 500
# Browsers and phones look these names up to decide whether to bypass local DNS.
BYPASS_CANARIES = {"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"}

Notify = Callable[[str, str, Decision], None]


class Cache:
    def __init__(self, size: int = 10_000):
        self._size = size
        self._items: OrderedDict[tuple, tuple[float, float, bytes]] = OrderedDict()

    def get(self, key: tuple) -> DNSRecord | None:
        if not (item := self._items.get(key)):
            return None
        stored, expires, raw = item
        now = time.monotonic()
        if now >= expires:
            del self._items[key]
            return None
        self._items.move_to_end(key)
        record = DNSRecord.parse(raw)
        for rr in (*record.rr, *record.auth):
            rr.ttl = max(0, rr.ttl - int(now - stored))
        return record

    def put(self, key: tuple, record: DNSRecord) -> None:
        ttls = [rr.ttl for rr in (*record.rr, *record.auth)]
        if record.header.rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN) or not ttls or min(ttls) <= 0:
            return
        now = time.monotonic()
        self._items[key] = (now, now + min(min(ttls), 3600), record.pack())
        if len(self._items) > self._size:
            self._items.popitem(last=False)


class _UpstreamUDP(asyncio.DatagramProtocol):
    def __init__(self, accept: Callable[[bytes], bool]):
        self.accept = accept
        self.reply: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

    def datagram_received(self, data: bytes, addr) -> None:
        if not self.reply.done() and self.accept(data):
            self.reply.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.reply.done():
            self.reply.set_exception(exc)


async def _read_tcp(reader: asyncio.StreamReader) -> bytes:
    return await reader.readexactly(int.from_bytes(await reader.readexactly(2)))


class Server:
    def __init__(self, cfg: Config, policy: Policy, store: Store, notify: Notify):
        self.cfg, self.policy, self.store, self.notify = cfg, policy, store, notify
        self.cache = Cache()
        self.networks = [ipaddress.ip_network(net) for net in cfg.allowed_clients]
        self._tasks: set[asyncio.Task] = set()
        self._udp: asyncio.DatagramTransport | None = None
        self._tcp: asyncio.Server | None = None

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._udp, _ = await loop.create_datagram_endpoint(
            lambda: _Listener(self), local_addr=(self.cfg.listen, self.cfg.port)
        )
        self._tcp = await asyncio.start_server(self._serve_tcp, self.cfg.listen, self.cfg.port)
        log.info("listening on %s port %s", self.cfg.listen, self.cfg.port)

    async def stop(self) -> None:
        if self._udp:
            self._udp.close()
        if self._tcp:
            self._tcp.close()
        for task in self._tasks:
            task.cancel()

    def client_allowed(self, client: str) -> bool:
        """Answer only home clients, so this can never become an open resolver."""
        address = ipaddress.ip_address(client.partition("%")[0])
        address = getattr(address, "ipv4_mapped", None) or address
        return any(address in net for net in self.networks)

    def on_udp(self, data: bytes, addr: tuple) -> None:
        if len(self._tasks) >= MAX_IN_FLIGHT or not self.client_allowed(addr[0]):
            return
        task = asyncio.get_running_loop().create_task(self._answer_udp(data, addr))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _answer_udp(self, data: bytes, addr: tuple) -> None:
        if (reply := await self.handle(data, addr[0])) is None:
            return
        raw = reply.pack()
        if len(raw) > UDP_LIMIT:  # Ask the client to retry over TCP.
            short = DNSRecord(reply.header, q=reply.q)
            short.header.tc = 1
            raw = short.pack()
        if self._udp and not self._udp.is_closing():
            self._udp.sendto(raw, addr)

    async def _serve_tcp(self, reader, writer) -> None:
        try:
            client = writer.get_extra_info("peername")[0]
            while self.client_allowed(client):
                data = await asyncio.wait_for(_read_tcp(reader), 10)
                if (reply := await self.handle(data, client)) is None:
                    break
                raw = reply.pack()
                writer.write(len(raw).to_bytes(2) + raw)
                await writer.drain()
        except (OSError, EOFError, TimeoutError):
            pass
        finally:
            writer.close()

    async def handle(self, data: bytes, client: str) -> DNSRecord | None:
        try:
            query = DNSRecord.parse(data)
        except Exception:  # dnslib raises several types on malformed input
            return None
        if query.header.qr or len(query.questions) != 1:
            return None
        try:
            return await self._resolve(query, client)
        except Exception:
            log.exception("query failed")
            return self._error(query, RCODE.SERVFAIL)

    async def _resolve(self, query: DNSRecord, client: str) -> DNSRecord:
        domain = str(query.q.qname).rstrip(".").lower()
        self.store.count_query()
        if domain in BYPASS_CANARIES:
            return self._error(query, RCODE.NXDOMAIN)

        decision = self.policy.decide(domain)
        if decision.action != "allow":
            self._record(client, domain, decision)
        elif self.cfg.log_allowed:
            self.store.add(client, domain, "allow", "")
        if decision.action == "block":
            return self._blocked(query)

        key = (domain, query.q.qtype, query.q.qclass)
        reply = self.cache.get(key)
        if reply is None:
            reply = await self._forward(query)
            if reply is None:
                return self._error(query, RCODE.SERVFAIL)
            self.cache.put(key, reply)
        if hidden := self._cloaked(domain, reply):
            self._record(client, domain, hidden)
            return self._blocked(query)
        reply.header.id = query.header.id
        reply.q.qname = query.q.qname  # Keep the client's letter case.
        return reply

    def _cloaked(self, domain: str, reply: DNSRecord) -> Decision | None:
        """Catch trackers that hide behind a first-party name with a CNAME."""
        if self.policy.paused or self.policy.blocklist.is_allowed(domain):
            return None
        for rr in reply.rr:
            if rr.rtype == QTYPE.CNAME:
                target = str(rr.rdata.label).rstrip(".").lower()
                if self.policy.blocklist.is_allowed(target):
                    continue
                if hit := self.policy.blocklist.lookup(target):
                    return Decision("block", hit[0], f"CNAME to {target} (rule: {hit[1]})")
        return None

    def _record(self, client: str, domain: str, decision: Decision) -> None:
        self.store.add(client, domain, decision.action, decision.category, decision.detail)
        self.notify(client, domain, decision)

    @staticmethod
    def _error(query: DNSRecord, rcode: int) -> DNSRecord:
        reply = query.reply(ra=1, aa=0)
        reply.header.rcode = rcode
        return reply

    @staticmethod
    def _blocked(query: DNSRecord) -> DNSRecord:
        reply = query.reply(ra=1, aa=0)
        sink = {QTYPE.A: A("0.0.0.0"), QTYPE.AAAA: AAAA("::")}.get(query.q.qtype)
        if sink:
            reply.add_answer(RR(query.q.qname, query.q.qtype, rdata=sink, ttl=BLOCK_TTL))
        return reply

    async def _forward(self, query: DNSRecord) -> DNSRecord | None:
        # A fresh random ID, a fresh source port and a matching question make spoofing hard.
        upstream_query = DNSRecord.question(str(query.q.qname), QTYPE[query.q.qtype])
        upstream_query.q.qclass = query.q.qclass
        upstream_query.header.id = secrets.randbits(16)
        raw = upstream_query.pack()

        def accept(data: bytes) -> bool:
            try:
                reply = DNSRecord.parse(data)
            except Exception:
                return False
            return (
                reply.header.qr == 1
                and reply.header.id == upstream_query.header.id
                and len(reply.questions) == 1
                and reply.q.qname == upstream_query.q.qname
                and reply.q.qtype == upstream_query.q.qtype
            )

        for upstream in self.cfg.upstreams:
            host, _, port = upstream.partition("#")
            address = (host, int(port or 53))
            try:
                data = await asyncio.wait_for(
                    self._ask_udp(raw, address, accept), self.cfg.upstream_timeout
                )
                if DNSRecord.parse(data).header.tc:
                    data = await asyncio.wait_for(
                        self._ask_tcp(raw, address), self.cfg.upstream_timeout
                    )
                    if not accept(data):
                        continue
                return DNSRecord.parse(data)
            except (OSError, EOFError, TimeoutError) as exc:
                log.warning("upstream %s failed: %s", upstream, type(exc).__name__)
        return None

    @staticmethod
    async def _ask_udp(raw: bytes, address: tuple, accept: Callable[[bytes], bool]) -> bytes:
        loop = asyncio.get_running_loop()
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: _UpstreamUDP(accept), remote_addr=address
        )
        try:
            transport.sendto(raw)
            return await protocol.reply
        finally:
            transport.close()

    @staticmethod
    async def _ask_tcp(raw: bytes, address: tuple) -> bytes:
        reader, writer = await asyncio.open_connection(*address)
        try:
            writer.write(len(raw).to_bytes(2) + raw)
            await writer.drain()
            return await _read_tcp(reader)
        finally:
            writer.close()


class _Listener(asyncio.DatagramProtocol):
    def __init__(self, server: Server):
        self.server = server

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        self.server.on_udp(data, addr)
