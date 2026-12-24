"""End-to-end tests: a real client socket, the real server, and fake outside services."""

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from dnslib import QTYPE, RCODE, RR, TXT, A, DNSRecord

from dns_sentry.blocklist import Blocklist
from dns_sentry.config import Config
from dns_sentry.phishing import PhishingDetector
from dns_sentry.policy import Policy
from dns_sentry.server import Server
from dns_sentry.store import Store
from dns_sentry.telegram import Telegram


class FakeUpstream(asyncio.DatagramProtocol):
    def __init__(self):
        self.hits = 0

    def connection_made(self, transport):
        self.transport = transport

    def answer(self, data, tcp=False):
        query = DNSRecord.parse(data)
        reply = query.reply()
        name = str(query.q.qname)
        if name == "cloaked.shop-site.com.":
            zone = f"{name} 60 CNAME t.ads.example.\nt.ads.example. 60 A 6.6.6.6"
            reply.add_answer(*RR.fromZone(zone))
        elif name == "big.site.com.":
            if tcp:
                for i in range(20):
                    reply.add_answer(RR(name, QTYPE.TXT, rdata=TXT("x" * 200 + str(i)), ttl=60))
            else:
                reply.header.tc = 1
        else:
            reply.add_answer(RR(name, QTYPE.A, rdata=A("1.2.3.4"), ttl=60))
        return reply.pack()

    def datagram_received(self, data, addr):
        self.hits += 1
        spoof = DNSRecord.parse(self.answer(data))
        spoof.header.id ^= 1  # A wrong-ID reply arrives first and must be ignored.
        spoof.rr = [RR("x.com", QTYPE.A, rdata=A("9.9.9.9"))]
        self.transport.sendto(spoof.pack(), addr)
        self.transport.sendto(self.answer(data), addr)

    async def tcp(self, reader, writer):
        data = await reader.readexactly(int.from_bytes(await reader.readexactly(2)))
        raw = self.answer(data, tcp=True)
        writer.write(len(raw).to_bytes(2) + raw)
        await writer.drain()
        writer.close()


async def ask(port, name, qtype="A", tcp=False):
    query = DNSRecord.question(name, qtype)
    raw = await asyncio.to_thread(query.send, "127.0.0.1", port, tcp, 3)
    return DNSRecord.parse(raw)


def scenario(test):
    def wrapper(tmp_path):
        async def body():
            loop = asyncio.get_running_loop()
            up_transport, up = await loop.create_datagram_endpoint(
                FakeUpstream, local_addr=("127.0.0.1", 0))
            up_port = up_transport.get_extra_info("sockname")[1]
            up_tcp = await asyncio.start_server(up.tcp, "127.0.0.1", up_port)
            # The first upstream is dead, so every query also exercises failover.
            cfg = Config(port=0, upstreams=["127.0.0.1#1", f"127.0.0.1#{up_port}"],
                         upstream_timeout=1, state_dir=str(tmp_path))
            blocklist = Blocklist(tmp_path, {})
            blocklist.rules = {"ads": {"ads.example"}, "phishing": {"evil.example"}}
            policy = Policy(blocklist, PhishingDetector(), 50, 70)
            store, events = Store(tmp_path / "e.db"), []
            server = Server(cfg, policy, store, lambda *event: events.append(event))
            free = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
            cfg.port = free.sockets[0].getsockname()[1]
            free.close()
            await free.wait_closed()
            await server.start()
            try:
                await test(cfg.port, up, server, store, events)
            finally:
                await server.stop()
                up_transport.close()
                up_tcp.close()
        asyncio.run(body())
    wrapper.__name__ = test.__name__
    return wrapper


@scenario
async def test_forwards_caches_and_ignores_spoofed_reply(port, up, server, store, events):
    for _ in range(2):
        reply = await ask(port, "wikipedia.org")
        assert str(reply.a.rdata) == "1.2.3.4"
    assert up.hits == 1 and events == []


@scenario
async def test_blocks_over_udp_and_tcp(port, up, server, store, events):
    for tcp in (False, True):
        reply = await ask(port, "x.ads.example", tcp=tcp)
        assert str(reply.a.rdata) == "0.0.0.0"
    assert str((await ask(port, "ads.example", "AAAA")).a.rdata) in ("::", "0:0:0:0:0:0:0:0")
    assert (await ask(port, "ads.example", "MX")).rr == []
    assert up.hits == 0
    assert store.today()["blocked"] == {"ads": 4}


@scenario
async def test_blocks_cname_cloaking(port, up, server, store, events):
    assert str((await ask(port, "cloaked.shop-site.com")).a.rdata) == "0.0.0.0"
    assert "CNAME" in events[0][2].detail


@scenario
async def test_large_answer_falls_back_to_tcp(port, up, server, store, events):
    reply = await ask(port, "big.site.com", "TXT")
    assert reply.header.tc == 1 and not reply.rr
    assert len((await ask(port, "big.site.com", "TXT", tcp=True)).rr) == 20


@scenario
async def test_canary_and_total_upstream_failure(port, up, server, store, events):
    assert (await ask(port, "use-application-dns.net")).header.rcode == RCODE.NXDOMAIN
    server.cfg.upstreams = ["127.0.0.1#1"]
    assert (await ask(port, "example.org")).header.rcode == RCODE.SERVFAIL


@scenario
async def test_outside_clients_and_garbage_are_ignored(port, up, server, store, events):
    assert not server.client_allowed("8.8.8.8")
    assert server.client_allowed("192.168.1.5") and server.client_allowed("::ffff:192.168.1.5")
    assert await server.handle(b"garbage", "127.0.0.1") is None


@pytest.fixture
def fake_api():
    sent, updates = [], [
        {"update_id": 1, "message": {"chat": {"id": 666}, "text": "/pause 60"}},
        {"update_id": 2, "message": {"chat": {"id": 42}, "text": "/block bad.com"}},
    ]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            result = []
            if self.path.endswith("sendMessage"):
                sent.append(body)
            else:
                result = [u for u in updates if u["update_id"] >= body["offset"]]
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "result": result}).encode())

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}", sent
    httpd.shutdown()


def test_only_the_owner_controls_the_bot(tmp_path, fake_api):
    url, sent = fake_api
    policy = Policy(Blocklist(tmp_path, {}), PhishingDetector(), 50, 70)
    cfg = Config(telegram_api=url, telegram_token="t", telegram_chat_id="42")
    bot = Telegram(cfg, policy, Store(tmp_path / "e.db"))

    async def body():
        task = asyncio.create_task(bot.run_commands())
        for _ in range(50):
            await asyncio.sleep(0.05)
            if sent:
                break
        task.cancel()

    asyncio.run(body())
    assert not policy.paused
    assert "bad.com" in policy.blocklist.block
    assert [m["chat_id"] for m in sent] == ["42"]
