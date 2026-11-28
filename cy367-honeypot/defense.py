"""Lab configuration, rolling detection rules, and nftables enforcement."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import subprocess
import time
import tomllib
import uuid
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class Config:
    interface: str
    subnet: ipaddress.IPv4Network
    addresses: tuple[str, ...]
    ports: tuple[int, ...]
    allowlist: tuple[ipaddress.IPv4Network, ...]
    banner: str
    window_seconds: int
    distinct_tcp_ports: int
    repeated_tcp_attempts: int
    repeated_pings: int
    sweep_destinations: int
    block_seconds: int

    @classmethod
    def load(cls, path: Path) -> Config:
        with path.open("rb") as handle:
            data = tomllib.load(handle)

        interface = data["interface"]
        if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface):
            raise ValueError("interface must be a Linux interface name, such as enp0s8")
        subnet = ipaddress.IPv4Network(data["subnet"])
        addresses = tuple(str(ipaddress.IPv4Address(address)) for address in data["addresses"])
        ports = tuple(data["ports"])
        if not addresses or len(set(addresses)) != len(addresses):
            raise ValueError("addresses must contain one or more unique IPv4 addresses")
        if any(ipaddress.IPv4Address(address) not in subnet for address in addresses):
            raise ValueError("all addresses must be in the lab subnet")
        if subnet.prefixlen < 31 and any(
            address in {str(subnet.network_address), str(subnet.broadcast_address)}
            for address in addresses
        ):
            raise ValueError("addresses must be assignable host addresses")
        if not ports or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise ValueError("ports must contain TCP port numbers from 1 to 65535")
        if len(set(ports)) != len(ports):
            raise ValueError("ports must be unique")

        banner = data.get("banner", "")
        if not isinstance(banner, str) or len(banner.encode()) > 256:
            raise ValueError("banner must be text of at most 256 UTF-8 bytes")
        allowlist = tuple(
            ipaddress.IPv4Network(entry, strict=False) for entry in data.get("allowlist", [])
        )
        allowlist += tuple(ipaddress.IPv4Network(address) for address in addresses)

        limits = {
            "window_seconds": 10,
            "distinct_tcp_ports": 3,
            "repeated_tcp_attempts": 6,
            "repeated_pings": 6,
            "sweep_destinations": 3,
            "block_seconds": 60,
        }
        for key, default in limits.items():
            value = data.get(key, default)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{key} must be a positive integer")
            limits[key] = value

        return cls(interface, subnet, addresses, ports, allowlist, banner, **limits)

    def in_scope(self, source: str, destination: str) -> bool:
        address = ipaddress.IPv4Address(source)
        return (
            address in self.subnet
            and not address.is_multicast
            and not address.is_unspecified
            and not (self.subnet.prefixlen < 31 and address in (
                self.subnet.network_address, self.subnet.broadcast_address
            ))
            and destination in self.addresses
        )


@dataclass(frozen=True)
class Observation:
    kind: str
    source: str
    destination: str
    source_port: int | None = None
    port: int | None = None
    sequence: int | None = None
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    )
    received_at: float = field(default_factory=time.monotonic)


@dataclass(frozen=True)
class Finding:
    reason: str
    count: int
    threshold: int
    target: str | int | None = None

    def describe(self):
        target = f" ({self.target})" if self.target is not None else ""
        return f"{self.reason}{target}: {self.count}, threshold {self.threshold}"


@dataclass
class SourceHistory:
    syns: dict[tuple, float] = field(default_factory=dict)
    tcp: deque[tuple[float, int]] = field(default_factory=deque)
    port_counts: Counter[int] = field(default_factory=Counter)
    pings: deque[tuple[float, str]] = field(default_factory=deque)
    destination_counts: Counter[str] = field(default_factory=Counter)
    alerts: dict[tuple, float] = field(default_factory=dict)

    def prune(self, cutoff: float):
        for records, counts in ((self.tcp, self.port_counts), (self.pings, self.destination_counts)):
            while records and records[0][0] <= cutoff:
                _, key = records.popleft()
                counts[key] -= 1
                if counts[key] == 0:
                    del counts[key]
        for records in (self.syns, self.alerts):
            # These dictionaries are inserted in time order.
            while records:
                oldest = next(iter(records))
                if records[oldest] > cutoff:
                    break
                del records[oldest]


class Detector:
    def __init__(self, config: Config):
        self.config = config
        self.history: dict[str, SourceHistory] = {}

    def prune(self, now: float):
        for source, history in list(self.history.items()):
            history.prune(now - self.config.window_seconds)
            if not (history.syns or history.pings or history.tcp or history.alerts):
                del self.history[source]

    def observe(self, event: Observation, now: float) -> tuple[bool, list[Finding], list[Finding]]:
        if event.kind == "tcp_connected":
            return False, [], []

        history = self.history.setdefault(event.source, SourceHistory())
        cfg = self.config
        history.prune(now - cfg.window_seconds)
        if event.kind == "tcp_syn":
            signature = (event.destination, event.source_port, event.port, event.sequence)
            if signature in history.syns:
                return True, [], []
            history.syns[signature] = now
            if event.port not in cfg.ports:
                return False, [], []
            history.tcp.append((now, event.port))
            history.port_counts[event.port] += 1
            candidates = [
                Finding("TCP trap-port probe", len(history.port_counts), cfg.distinct_tcp_ports),
                Finding(
                    "Repeated TCP trap-port attempts",
                    history.port_counts[event.port], cfg.repeated_tcp_attempts, event.port,
                ),
            ]
        else:
            history.pings.append((now, event.destination))
            history.destination_counts[event.destination] += 1
            candidates = [
                Finding(
                    "Repeated pings", history.destination_counts[event.destination],
                    cfg.repeated_pings, event.destination,
                ),
                Finding("Ping sweep", len(history.destination_counts), cfg.sweep_destinations),
            ]

        findings = [finding for finding in candidates if finding.count >= finding.threshold]
        new_alerts = []
        for finding in findings:
            key = (finding.reason, finding.target)
            if key not in history.alerts:
                history.alerts[key] = now
                new_alerts.append(finding)
        return False, findings, new_alerts


class FirewallError(RuntimeError):
    pass


class NftFirewall:
    def __init__(self, config: Config, run=subprocess.run):
        self.config = config
        self.run = run
        self.table = f"cy367_{uuid.uuid4().hex[:12]}"
        self.installed = False

    async def command(self, *args, script=None):
        try:
            result = await asyncio.to_thread(
                self.run, ["nft", *args], input=script,
                capture_output=True, text=True, check=True, timeout=4,
            )
        except subprocess.CalledProcessError as exc:
            raise FirewallError(exc.stderr.strip() or f"nft exited with status {exc.returncode}") from exc
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FirewallError(str(exc)) from exc
        return result.stdout

    async def start(self):
        addresses = ", ".join(self.config.addresses)
        script = (
            f"create table ip {self.table}\n"
            f"add set ip {self.table} blocked {{ type ipv4_addr; flags timeout; }}\n"
            f"add counter ip {self.table} blocked_packets\n"
            f"add chain ip {self.table} incoming "
            "{ type filter hook input priority -10; policy accept; }\n"
            f'add rule ip {self.table} incoming iifname "{self.config.interface}" '
            f"ip daddr {{ {addresses} }} ip saddr @blocked counter name blocked_packets drop\n"
        )
        await self.command("-f", "-", script=script)
        self.installed = True

    async def block(self, source: str, seconds: int):
        address = ipaddress.IPv4Address(source)
        await self.command(
            "add", "element", "ip", self.table, "blocked",
            "{", str(address), "timeout", f"{seconds}s", "}",
        )

    async def drop_count(self) -> int:
        output = await self.command("-j", "list", "counter", "ip", self.table, "blocked_packets")
        try:
            for item in json.loads(output)["nftables"]:
                if item.get("counter", {}).get("name") == "blocked_packets":
                    return int(item["counter"]["packets"])
        except (ValueError, TypeError, KeyError) as exc:
            raise FirewallError("unexpected nftables counter output") from exc
        raise FirewallError("nftables drop counter was missing")

    async def close(self):
        if self.installed:
            await self.command("delete", "table", "ip", self.table)
            self.installed = False


@dataclass(frozen=True)
class ActiveBlock:
    started: float
    deadline: float
    reasons: str


class Defense:
    def __init__(self, config: Config, audit, firewall=None, clock=time.monotonic):
        self.config = config
        self.audit = audit
        self.firewall = firewall
        self.clock = clock
        self.detector = Detector(config)
        self.active: dict[str, ActiveBlock] = {}
        self.next_prune = clock()

    def expire_blocks(self, now: float):
        for source, block in list(self.active.items()):
            if block.deadline <= now:
                del self.active[source]
                self.audit.write(
                    "firewall", source=source, action="block_expired", reason=block.reasons,
                    duration_seconds=self.config.block_seconds,
                    elapsed_seconds=self.config.block_seconds, suspicious=True,
                )

    def tick(self, observed_through: float):
        self.expire_blocks(observed_through)
        if observed_through >= self.next_prune:
            self.detector.prune(observed_through)
            self.next_prune = observed_through + 1

    async def handle(self, event: Observation):
        self.tick(event.received_at)
        duplicate, findings, alerts = self.detector.observe(event, event.received_at)
        active = self.active.get(event.source)
        observed_during_block = active is not None and active.started <= event.received_at
        self.audit.write(
            event.kind, timestamp=event.timestamp, source=event.source,
            destination=event.destination, protocol="ICMP" if event.kind == "icmp_echo" else "TCP",
            port=event.port, source_port=event.source_port,
            action="source_block_active" if observed_during_block else None,
            reason="; ".join(finding.describe() for finding in findings) or None,
            suspicious=observed_during_block or bool(findings), retransmission=duplicate,
        )

        for finding in alerts:
            self.audit.write(
                "alert", source=event.source, destination=event.destination,
                protocol="ICMP" if event.kind == "icmp_echo" else "TCP", port=event.port,
                reason=finding.describe(), count=finding.count, threshold=finding.threshold,
                suspicious=True,
            )
        if not findings or active is not None:
            return

        address = ipaddress.IPv4Address(event.source)
        trusted = any(address in network for network in self.config.allowlist)
        if (trusted or self.firewall is None) and not alerts:
            return

        # Retry failures at most once per source per detection window, rather than per packet.
        history = self.detector.history[event.source]
        attempt_key = ("firewall attempt", None)
        if attempt_key in history.alerts:
            return
        history.alerts[attempt_key] = event.received_at

        reasons = "; ".join(finding.describe() for finding in findings)
        seconds = self.config.block_seconds
        detail = None
        if trusted:
            action = "allowlisted"
        elif self.firewall is None:
            action = "would_block"
        else:
            try:
                await self.firewall.block(event.source, seconds)
            except FirewallError as exc:
                action = "block_failed"
                detail = str(exc)
            else:
                action = "block_applied"
                started = self.clock()
                self.active[event.source] = ActiveBlock(started, started + seconds, reasons)

        self.audit.write(
            "firewall", source=event.source, action=action, reason=reasons, detail=detail,
            duration_seconds=seconds if action != "allowlisted" else None, suspicious=True,
        )

    async def finish(self):
        if self.firewall is None or not self.firewall.installed:
            return

        counter_error = None
        count = None
        try:
            try:
                count = await self.firewall.drop_count()
            except FirewallError as exc:
                counter_error = str(exc)
            finally:
                await self.firewall.close()

        except FirewallError as exc:
            self.audit.write("firewall", action="cleanup_failed", detail=str(exc), suspicious=True)
            raise
        else:
            if counter_error is None:
                self.audit.write("firewall", action="drops_confirmed", count=count)
            else:
                self.audit.write("firewall", action="counter_failed", detail=counter_error)
            now = self.clock()
            self.expire_blocks(now)
            for source, block in self.active.items():
                self.audit.write(
                    "firewall", source=source, action="block_removed", reason=block.reasons,
                    duration_seconds=self.config.block_seconds,
                    elapsed_seconds=round(now - block.started, 3), suspicious=True,
                )
            self.active.clear()
            self.audit.write("firewall", action="table_removed", detail=self.firewall.table)
