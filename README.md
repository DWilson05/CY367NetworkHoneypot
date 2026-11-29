# CY-367 Honeypot lab

Damon Wilson · Network Security final

The honeypot listens on unused TCP ports, records incoming TCP connection attempts and ICMP echo requests, and flags probing in a rolling window. Live enforcement temporarily blocks flagged IPv4 sources on the lab interface. A browser-readable report is generated on shutdown.

## Set up the two-VM lab

Connect both VirtualBox VM lab adapters to the same **Internal Network**, for example `cy367-lab`. On the protected Linux VM, use `ip -br -4 addr` to find the lab interface. The examples use `enp0s8`; replace it with the interface name shown on your VM if different.

| Machine | Example IPv4 addresses | Role |
| --- | --- | --- |
| Protected VM | `192.168.56.10/24`, `192.168.56.11/24`, `192.168.56.12/24` | Honeypot, capture and firewall |
| Lab client VM | `192.168.56.20/24` | Independent lab client |

Assign any missing addresses to the correct lab adapter. These commands set the example addresses until reboot.

```bash
# Protected VM
sudo ip link set enp0s3 up
sudo ip addr add 192.168.56.10/24 dev enp0s3
sudo ip addr add 192.168.56.11/24 dev enp0s3
sudo ip addr add 192.168.56.12/24 dev enp0s3
```

```bash
# Lab client VM
sudo ip link set enp0s3 up
sudo ip addr add 192.168.56.20/24 dev enp0s3
```

On Debian or Ubuntu, install the live program's OS tools on the protected VM with `sudo apt install iproute2 nftables`. Python requires no third-party packages. Edit `config.toml` so the interface, addresses, subnet, and allowlist match your lab. Choose ports that are free on the protected VM.

## Run live

```bash
# Observe and propose blocks. Live capture requires CAP_NET_RAW.
sudo python3 honeypot.py --output runs

# Observe and apply temporary blocks. Also requires CAP_NET_ADMIN.
sudo python3 honeypot.py --enforce --output runs
```

The enforcement run prints the name of its dedicated `cy367_…` nftables table. Press Ctrl+C or send SIGTERM to stop capture, drain queued events, remove that table, and write the report. The kernel expires individual blocks even if the program is abruptly terminated. A forced kill can leave the dedicated table behind and skips HTML generation.
