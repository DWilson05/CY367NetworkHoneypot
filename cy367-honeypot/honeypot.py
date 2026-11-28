"""Run the CY-367 IPv4 honeypot on one Linux lab interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from audit import Audit
from defense import Config, Defense, FirewallError, NftFirewall, Observation


ETH_P_IP = 0x0800
PACKET_HOST = 0
SOL_PACKET = 263
PACKET_STATISTICS = 6

ROOT = Path(__file__).resolve().parent


def parse_packet(packet: bytes, config: Config) -> Observation | None:
    """Parse the header from an IPv4 datagram delivered by AF_PACKET."""
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    ip_header = (packet[0] & 15) * 4
    total_length, _, fragment = struct.unpack_from("!HHH", packet, 2)
    if ip_header < 20 or fragment & 0x1FFF:
        return None
    end = min(len(packet), total_length)
    protocol = packet[9]
    header_size = {socket.IPPROTO_TCP: 20, socket.IPPROTO_ICMP: 8}.get(protocol)
    if header_size is None or end < ip_header + header_size:
        return None

    source = socket.inet_ntoa(packet[12:16])
    destination = socket.inet_ntoa(packet[16:20])
    if not config.in_scope(source, destination):
        return None

    if protocol == socket.IPPROTO_ICMP:
        if packet[ip_header:ip_header + 2] == b"\x08\x00":
            return Observation("icmp_echo", source, destination)
        return None

    tcp_header_size = (packet[ip_header + 12] >> 4) * 4
    if tcp_header_size < 20 or end < ip_header + tcp_header_size:
        return None
    flags = packet[ip_header + 13]
    if (flags & 0x17) != 0x02:  # SYN present, ACK/RST/FIN absent.
        return None
    source_port, port, sequence = struct.unpack_from("!HHI", packet, ip_header)
    return Observation("tcp_syn", source, destination, source_port, port, sequence)


class PacketCapture:
    def __init__(self, config, publish, stop):
        self.config = config
        self.publish = publish
        self.stop = stop
        self.error = None
        self.loop = asyncio.get_running_loop()
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP))
        try:
            self.socket.bind((config.interface, ETH_P_IP))
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
            self.socket.setblocking(False)
        except OSError:
            self.socket.close()
            raise

    def start(self):
        self.loop.add_reader(self.socket, self.read)

    def read(self):
        # Yield regularly so listeners, timers and shutdown can make progress.
        for _ in range(128):
            try:
                packet, address = self.socket.recvfrom(128)
            except BlockingIOError:
                break
            except OSError as exc:
                self.error = exc
                self.loop.remove_reader(self.socket)
                self.stop.set()
                break
            if address[2] == PACKET_HOST:
                observation = parse_packet(packet, self.config)
                if observation is not None:
                    self.publish(observation)

    def close(self, audit):
        self.loop.remove_reader(self.socket)
        try:
            statistics = self.socket.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
            _, dropped = struct.unpack("=II", statistics)
            audit.write("capture", action="capture_socket_drops", count=dropped, suspicious=bool(dropped))
        except OSError as exc:
            audit.write("capture", action="capture_statistics_failed", detail=str(exc))
        finally:
            self.socket.close()


async def create_listeners(config, publish, servers, connections):
    async def serve(writer):
        try:
            if config.banner:
                writer.write(config.banner.encode("utf-8"))
                await asyncio.wait_for(writer.drain(), timeout=1)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    def connected(reader, writer):
        source, source_port = writer.get_extra_info("peername")
        destination, port = writer.get_extra_info("sockname")
        if config.in_scope(source, destination):
            publish(Observation("tcp_connected", source, destination, source_port, port))
            task = asyncio.create_task(serve(writer))
            connections.add(task)
            task.add_done_callback(connections.discard)
        else:
            writer.close()

    for address in config.addresses:
        for port in config.ports:
            server = await asyncio.start_server(connected, address, port, start_serving=False)
            servers.append(server)


def check_addresses(config):
    try:
        result = subprocess.run(
            ["ip", "-j", "-4", "addr", "show", "dev", config.interface],
            check=True, text=True, capture_output=True, timeout=4,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(exc.stderr.strip() or "could not list interface addresses") from exc
    configured = {
        row["local"] for link in json.loads(result.stdout) for row in link.get("addr_info", [])
    }
    missing = set(config.addresses) - configured
    if missing:
        raise RuntimeError(f"IPv4 addresses missing on {config.interface}: {', '.join(sorted(missing))}")


async def consume(queue, defense):
    while True:
        try:
            observation = await asyncio.wait_for(queue.get(), timeout=0.25)
        except asyncio.TimeoutError:
            if queue.empty():
                defense.tick(time.monotonic())
            continue
        if observation is None:
            break
        await defense.handle(observation)


async def serve_live(config, audit, defense, stop):
    queue = asyncio.Queue(maxsize=4096)
    servers = []
    connections = set()
    overflow = 0
    worker = asyncio.create_task(consume(queue, defense))
    stop_waiter = asyncio.create_task(stop.wait())
    capture = None

    def publish(observation):
        nonlocal overflow
        try:
            queue.put_nowait(observation)
        except asyncio.QueueFull:
            overflow += 1

    try:
        check_addresses(config)
        try:
            capture = PacketCapture(config, publish, stop)
        except PermissionError as exc:
            raise RuntimeError("live capture needs CAP_NET_RAW on the lab VM") from exc
        await create_listeners(config, publish, servers, connections)
        if defense.firewall is not None:
            await defense.firewall.start()
            audit.write("firewall", action="table_installed", detail=defense.firewall.table)
        for server in servers:
            await server.start_serving()
        capture.start()
        audit.write(
            "status", action="listening",
            detail=f"{config.interface} · {', '.join(config.addresses)} · TCP {config.ports}",
        )
        await asyncio.wait({stop_waiter, worker}, return_when=asyncio.FIRST_COMPLETED)
        if capture.error is not None:
            raise capture.error
    finally:
        stop_waiter.cancel()
        await asyncio.gather(stop_waiter, return_exceptions=True)
        if capture is not None:
            capture.close(audit)
        for server in servers:
            server.close()
        if connections:
            await asyncio.gather(*connections)
        for server in servers:
            await server.wait_closed()
        if overflow:
            audit.write("capture", action="observation_queue_drops", count=overflow, suspicious=True)

        if not worker.done():
            # The room needed for the sentinel may appear while the worker is
            # waiting for the firewall. Also watch for a failed worker.
            enqueue_end = asyncio.create_task(queue.put(None))
            await asyncio.wait({worker, enqueue_end}, return_when=asyncio.FIRST_COMPLETED)
            if not enqueue_end.done():
                enqueue_end.cancel()
                await asyncio.gather(enqueue_end, return_exceptions=True)
        await worker


async def demo(config, audit, defense):
    """Feed synthetic observations directly into the detector. Open no sockets."""
    from ipaddress import IPv4Address

    destination = config.addresses[0]
    available = (
        str(address) for address in config.subnet.hosts() if str(address) not in config.addresses
    )
    untrusted = (
        source for source in available
        if not any(IPv4Address(source) in network for network in config.allowlist)
    )
    sources = []
    for example in ("192.168.56.20", "192.168.56.21", "192.168.56.22", "192.168.56.23"):
        if config.in_scope(example, destination) and not any(
            IPv4Address(example) in network for network in config.allowlist
        ):
            sources.append(example)
    for source in untrusted:
        if len(sources) >= 4:
            break
        if source not in sources:
            sources.append(source)
    if len(sources) < 4:
        raise ValueError("demo needs at least four untrusted IPv4 source addresses in the subnet")

    audit.write("status", action="demo_started", detail="Synthetic traffic. No network or firewall activity.")
    await defense.handle(Observation("icmp_echo", sources[0], destination))
    await defense.handle(Observation("tcp_syn", sources[0], destination, 45000, config.ports[0], 123))
    await defense.handle(Observation("tcp_connected", sources[0], destination, 45000, config.ports[0]))
    for index, port in enumerate(config.ports[:config.distinct_tcp_ports]):
        await defense.handle(Observation("tcp_syn", sources[1], destination, 46000 + index, port, 1))
    for _ in range(config.repeated_pings):
        await defense.handle(Observation("icmp_echo", sources[2], destination))
    for address in config.addresses[:config.sweep_destinations]:
        await defense.handle(Observation("icmp_echo", sources[3], address))


async def run(args, config):
    mode = "Synthetic dry run" if args.demo else ("Live enforcement" if args.enforce else "Live dry run")
    audit = Audit(args.output, mode)
    firewall = NftFirewall(config) if args.enforce else None
    defense = Defense(config, audit, firewall)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    signals = []
    exit_code = 0
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                # Windows supports the synthetic demo and asyncio.run's Ctrl+C handling.
                break
            signals.append(sig)
        if args.demo:
            await demo(config, audit, defense)
        else:
            if not sys.platform.startswith("linux"):
                raise RuntimeError("live capture is available only on Linux")
            await serve_live(config, audit, defense, stop)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        audit.write("error", detail=str(exc), suspicious=True)
        exit_code = 1
    finally:
        try:
            try:
                await defense.finish()
            except FirewallError:
                exit_code = 1
            audit.write("status", action="run_finished", detail=mode)
        finally:
            report = audit.finish()
            for sig in signals:
                loop.remove_signal_handler(sig)
            print(f"Report: {report.resolve()}")
            print(f"Audit log: {audit.log_path.resolve()}")
    return exit_code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config.toml")
    parser.add_argument("--output", type=Path, default=Path("runs"))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--demo", action="store_true", help="synthetic dry run with no sockets or privileges")
    modes.add_argument("--enforce", action="store_true", help="enable temporary nftables blocks")
    args = parser.parse_args()
    try:
        config = Config.load(args.config)
        return asyncio.run(run(args, config))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Honeypot: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
