"""Synthetic detector tests and a local TCP listener test."""

import asyncio
import ipaddress
import json
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import honeypot
from audit import render_report
from defense import Config, Defense, FirewallError, NftFirewall, Observation


CONFIG = Config.load(Path(__file__).with_name("config.toml"))
DESTINATION = CONFIG.addresses[0]
SOURCE = "192.168.56.20"


class MemoryAudit:
    def __init__(self):
        self.rows = []

    def write(self, kind, **fields):
        self.rows.append({"event": kind, **fields})

    def actions(self):
        return [row["action"] for row in self.rows if row.get("action")]


class FakeFirewall:
    table = "cy367_test"

    def __init__(self, fail=False):
        self.installed = True
        self.calls = []
        self.fail = fail

    async def block(self, source, seconds):
        self.calls.append((source, seconds))
        if self.fail:
            raise FirewallError("permission denied")

    async def drop_count(self):
        return 2

    async def close(self):
        self.installed = False


class DetectionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.audit = MemoryAudit()
        self.now = 100.0

    def make_defense(self, firewall=None, config=CONFIG):
        return Defense(config, self.audit, firewall, clock=lambda: self.now)

    def event(self, kind="icmp_echo", source=SOURCE, destination=DESTINATION, **tcp):
        return Observation(kind, source, destination, received_at=self.now, **tcp)

    async def test_single_ping_is_logged_without_an_alert(self):
        await self.make_defense().handle(self.event())
        self.assertEqual(len(self.audit.rows), 1)
        self.assertEqual(self.audit.rows[0]["event"], "icmp_echo")
        self.assertFalse(self.audit.rows[0]["suspicious"])

    async def test_tcp_distinct_ports_retransmission_and_acceptance(self):
        defense = self.make_defense()
        first = self.event("tcp_syn", source_port=43000, port=8001, sequence=10)
        await defense.handle(first)
        await defense.handle(first)
        await defense.handle(self.event("tcp_connected", source_port=43000, port=8001))
        await defense.handle(self.event("tcp_syn", source_port=43002, port=8002, sequence=16))
        self.assertEqual(self.audit.actions(), [])
        await defense.handle(self.event("tcp_syn", source_port=43003, port=8003, sequence=20))

        alerts = [row for row in self.audit.rows if row["event"] == "alert"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["count"], 3)
        self.assertEqual(alerts[0]["threshold"], 3)
        self.assertTrue(self.audit.rows[1]["retransmission"])
        self.assertEqual(self.audit.actions(), ["would_block"])

    async def test_repeated_tcp_and_nontraps(self):
        defense = self.make_defense()
        for index in range(12):
            await defense.handle(self.event("tcp_syn", source_port=45000, port=22, sequence=index))
        for index in range(8):
            await defense.handle(self.event("tcp_syn", source_port=45000, port=8001, sequence=1))
        self.assertEqual(self.audit.actions(), [])
        for index in range(2, 7):
            await defense.handle(self.event("tcp_syn", source_port=45000, port=8001, sequence=index))
        alerts = [row for row in self.audit.rows if row["event"] == "alert"]
        self.assertEqual([row["count"] for row in alerts], [6])
        self.assertIn("Repeated TCP", alerts[0]["reason"])

    async def test_repeated_pings_use_the_window_and_destination(self):
        defense = self.make_defense()
        for _ in range(5):
            await defense.handle(self.event())
        self.now += 10
        for _ in range(5):
            await defense.handle(self.event())
        await defense.handle(self.event(destination=CONFIG.addresses[1]))
        self.assertEqual(self.audit.actions(), [])
        await defense.handle(self.event())
        self.assertEqual(self.audit.actions(), ["would_block"])
        self.assertTrue(any("Repeated pings" in (row.get("reason") or "") for row in self.audit.rows))

    async def test_sweep_uses_distinct_destinations_by_source(self):
        defense = self.make_defense()
        await defense.handle(self.event(destination=CONFIG.addresses[0]))
        await defense.handle(self.event(destination=CONFIG.addresses[0]))
        await defense.handle(self.event(destination=CONFIG.addresses[1]))
        await defense.handle(self.event(source="192.168.56.21", destination=CONFIG.addresses[2]))
        self.assertEqual(self.audit.actions(), [])
        await defense.handle(self.event(destination=CONFIG.addresses[2]))
        self.assertEqual(self.audit.actions(), ["would_block"])
        self.assertTrue(any("Ping sweep" in (row.get("reason") or "") for row in self.audit.rows))

    async def test_allowlist_ip_and_cidr_keep_logging(self):
        firewall = FakeFirewall()
        config = replace(CONFIG, allowlist=(
            *CONFIG.allowlist, ipaddress.IPv4Network("192.168.56.240/28"),
        ))
        defense = self.make_defense(firewall, config)
        for source in ("192.168.56.30", "192.168.56.245"):
            for _ in range(6):
                await defense.handle(self.event(source=source))
        self.assertEqual(firewall.calls, [])
        self.assertEqual(self.audit.actions(), ["allowlisted", "allowlisted"])
        self.assertEqual(sum(row["event"] == "icmp_echo" for row in self.audit.rows), 12)

    async def test_block_expiration_post_block_observations_and_counter(self):
        firewall = FakeFirewall()
        defense = self.make_defense(firewall)
        for _ in range(6):
            await defense.handle(self.event())
        self.now += 1
        await defense.handle(self.event())
        self.assertEqual(firewall.calls, [(SOURCE, 60)])
        self.assertEqual(self.audit.rows[-1]["action"], "source_block_active")
        self.now += 59
        defense.tick(self.now)
        await defense.finish()

        self.assertEqual(self.audit.actions(), [
            "block_applied", "source_block_active", "block_expired", "drops_confirmed", "table_removed",
        ])
        self.assertEqual(self.audit.rows[-2]["count"], 2)
        self.assertFalse(firewall.installed)

    async def test_shutdown_removes_active_block(self):
        firewall = FakeFirewall()
        defense = self.make_defense(firewall)
        for _ in range(6):
            await defense.handle(self.event())
        self.now += 2
        await defense.finish()
        removed = next(row for row in self.audit.rows if row.get("action") == "block_removed")
        self.assertEqual(removed["elapsed_seconds"], 2)
        self.assertEqual(defense.active, {})

    async def test_shutdown_removes_table_if_counter_is_unavailable(self):
        class CounterFailure(FakeFirewall):
            async def drop_count(self):
                raise FirewallError("counter unavailable")

        firewall = CounterFailure()
        await self.make_defense(firewall).finish()
        self.assertFalse(firewall.installed)
        self.assertEqual(self.audit.actions(), ["counter_failed", "table_removed"])

    async def test_failed_block_is_logged_and_can_retry(self):
        firewall = FakeFirewall(fail=True)
        defense = self.make_defense(firewall)
        for _ in range(9):
            await defense.handle(self.event())
        self.assertEqual(self.audit.actions(), ["block_failed"])
        self.assertEqual(self.audit.rows[-1]["event"], "icmp_echo")
        self.assertEqual(defense.active, {})
        self.now += 10
        firewall.fail = False
        for _ in range(6):
            await defense.handle(self.event())
        self.assertEqual(self.audit.actions(), ["block_failed", "block_applied"])


class PacketTests(unittest.TestCase):
    def packet(self, protocol, payload, source=SOURCE, destination=DESTINATION, fragment=0):
        return struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 3, fragment,
            64, protocol, 0, socket.inet_aton(source), socket.inet_aton(destination),
        ) + payload

    def test_incoming_syn_and_syn_ack(self):
        for flags, expected in [(0x02, True), (0xC2, True), (0x12, False)]:
            tcp = struct.pack("!HHIIBBHHH", 45000, 8001, 123, 0, 0x50, flags, 0, 0, 0)
            event = honeypot.parse_packet(self.packet(socket.IPPROTO_TCP, tcp), CONFIG)
            self.assertEqual(event is not None, expected)
            if event:
                self.assertEqual((event.source, event.port, event.sequence), (SOURCE, 8001, 123))

    def test_only_in_scope_echo_requests(self):
        request = struct.pack("!BBHHH", 8, 0, 0, 12, 1)
        protocol = socket.IPPROTO_ICMP
        self.assertEqual(honeypot.parse_packet(self.packet(protocol, request), CONFIG).kind, "icmp_echo")
        self.assertIsNone(honeypot.parse_packet(self.packet(protocol, request, destination=SOURCE), CONFIG))
        self.assertIsNone(honeypot.parse_packet(self.packet(protocol, request, source="192.0.2.1"), CONFIG))
        self.assertIsNone(honeypot.parse_packet(self.packet(protocol, request, fragment=1), CONFIG))
        reply = b"\x00" + request[1:]
        self.assertIsNone(honeypot.parse_packet(self.packet(protocol, reply), CONFIG))
        self.assertIsNone(honeypot.parse_packet(self.packet(protocol, request)[:-1], CONFIG))


class FirewallTests(unittest.IsolatedAsyncioTestCase):
    async def test_command_arguments_scope_timeout_counter_and_cleanup(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps({
                "nftables": [{"counter": {"name": "blocked_packets", "packets": 4}}],
            }))

        firewall = NftFirewall(CONFIG, run=fake_run)
        await firewall.start()
        await firewall.block(SOURCE, 60)
        self.assertEqual(await firewall.drop_count(), 4)
        await firewall.close()

        table = firewall.table
        self.assertTrue(table.startswith("cy367_"))
        self.assertEqual(calls[0][0], ["nft", "-f", "-"])
        script = calls[0][1]["input"]
        self.assertIn(f'create table ip {table}', script)
        self.assertIn('hook input', script)
        self.assertIn('iifname "enp0s8" ip daddr { 192.168.56.10, 192.168.56.11, 192.168.56.12 }', script)
        self.assertIn("ip saddr @blocked counter name blocked_packets drop", script)
        self.assertEqual(calls[1][0], [
            "nft", "add", "element", "ip", table, "blocked", "{", SOURCE, "timeout", "60s", "}",
        ])
        self.assertEqual(calls[-1][0], ["nft", "delete", "table", "ip", table])

    async def test_nft_start_failure_does_not_claim_table_ownership(self):
        def fake_run(args, **kwargs):
            raise subprocess.CalledProcessError(1, args, stderr="permission denied")

        firewall = NftFirewall(CONFIG, run=fake_run)
        with self.assertRaisesRegex(FirewallError, "permission denied"):
            await firewall.start()
        self.assertFalse(firewall.installed)
        await firewall.close()


class ProgramTests(unittest.IsolatedAsyncioTestCase):
    async def test_live_shutdown_drains_pending_observations(self):
        class SyntheticCapture:
            error = None

            def __init__(self, config, publish, stop):
                self.publish = publish
                self.stop = stop

            def start(self):
                for _ in range(6):
                    self.publish(Observation("icmp_echo", SOURCE, DESTINATION))
                self.stop.set()

            def close(self, audit):
                audit.write("capture", action="capture_stopped")

        async def no_listeners(*args):
            pass

        audit = MemoryAudit()
        with (
            patch.object(honeypot, "PacketCapture", SyntheticCapture),
            patch.object(honeypot, "check_addresses"),
            patch.object(honeypot, "create_listeners", no_listeners),
        ):
            await asyncio.wait_for(
                honeypot.serve_live(CONFIG, audit, Defense(CONFIG, audit), asyncio.Event()), 2,
            )
        self.assertEqual(sum(row["event"] == "icmp_echo" for row in audit.rows), 6)
        self.assertIn("capture_stopped", audit.actions())
        self.assertIn("would_block", audit.actions())

    async def test_tcp_listener_sends_banner_and_confirms_acceptance(self):
        config = replace(
            CONFIG, subnet=ipaddress.IPv4Network("127.0.0.0/8"),
            addresses=("127.0.0.1",), ports=(0,),
        )
        servers, connections, events = [], set(), []
        await honeypot.create_listeners(config, events.append, servers, connections)
        server = servers[0]
        try:
            await server.start_serving()
            port = server.sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                self.assertEqual(await asyncio.wait_for(reader.read(), 2), config.banner.encode())
                self.assertEqual(events[0].kind, "tcp_connected")
                self.assertEqual(events[0].port, port)
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            server.close()
            if connections:
                await asyncio.gather(*connections)
            await server.wait_closed()

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses Linux signal handling")
    async def test_signal_shutdown_writes_report(self):
        async def signal_live(config, audit, defense, stop):
            await defense.handle(Observation("icmp_echo", SOURCE, DESTINATION))
            signal.raise_signal(shutdown_signal)
            await asyncio.wait_for(stop.wait(), 2)

        for shutdown_signal in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(shutdown_signal=shutdown_signal), tempfile.TemporaryDirectory() as folder:
                args = SimpleNamespace(output=Path(folder), demo=False, enforce=False)
                with patch.object(honeypot, "serve_live", signal_live):
                    self.assertEqual(await honeypot.run(args, CONFIG), 0)
                report = next(Path(folder).glob("*.html"))
                self.assertIn("run_finished", report.read_text(encoding="utf-8"))

    def test_end_to_end_unprivileged_demo_and_html(self):
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run(
                [sys.executable, str(honeypot.ROOT / "honeypot.py"), "--demo", "--output", folder],
                check=True, capture_output=True, text=True, timeout=10,
            )
            report = next(Path(folder).glob("*.html"))
            log = next(Path(folder).glob("*.jsonl"))
            rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
            proposed = [row for row in rows if row.get("action") == "would_block"]
            self.assertEqual(len(proposed), 3)
            self.assertTrue(all(row["duration_seconds"] == 60 for row in proposed))
            self.assertFalse(any(row.get("action") == "block_applied" for row in rows))
            markup = report.read_text(encoding="utf-8")
            self.assertIn("class='flagged'", markup)
            self.assertIn("Firewall drops confirmed", markup)
            self.assertIn("Ping sweep", markup)
            self.assertIn(str(report), result.stdout)

    def test_html_escapes_logged_details(self):
        markup = render_report(
            [{"timestamp": "2026-01-01", "event": "error", "detail": "<script>x</script>"}],
            "Test", "audit.jsonl",
        )
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", markup)
        self.assertNotIn("<script>", markup)


if __name__ == "__main__":
    unittest.main()
