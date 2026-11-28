"""Write a JSON Lines audit log and generate a standalone HTML report."""

import html
import json
import sys
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


SUSPICIOUS_ACTIONS = {
    "allowlisted", "would_block", "block_applied", "block_failed",
    "block_expired", "block_removed",
}


class Audit:
    def __init__(self, directory: Path, mode: str):
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run_id = f"{stamp}-{uuid.uuid4().hex[:8]}"
        self.log_path = directory / f"honeypot-{run_id}.jsonl"
        self.report_path = directory / f"honeypot-{run_id}.html"
        self.handle = self.log_path.open("x", encoding="utf-8", buffering=1)
        self.mode = mode

    def write(self, kind: str, *, timestamp=None, **fields):
        row = {
            "timestamp": timestamp or datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": kind,
            **{key: value for key, value in fields.items() if value is not None},
        }
        self.handle.write(json.dumps(row, ensure_ascii=True) + "\n")
        suspicious = row.get("suspicious")
        label = f"SUSPICIOUS / {kind.upper()}" if suspicious else kind.upper()
        if suspicious and sys.stdout.isatty():
            label = f"\033[1;31m{label}\033[0m"
        destination = row.get("destination") or ""
        if row.get("port") is not None:
            destination += f":{row['port']}"
        parts = [
            f"[{row['timestamp']}] [{label}]", row.get("source"),
            f"→ {destination}" if destination else None, row.get("action"),
            row.get("reason"), row.get("detail"),
            f"count={row['count']}" if "count" in row and "reason" not in row else None,
            "TCP SYN retransmission" if row.get("retransmission") else None,
        ]
        print(" ".join(str(part) for part in parts if part), flush=True)

    def finish(self):
        self.handle.close()
        with self.log_path.open(encoding="utf-8") as handle:
            rows = sorted((json.loads(line) for line in handle), key=lambda row: row["timestamp"])
        temporary = self.report_path.with_suffix(".tmp")
        temporary.write_text(render_report(rows, self.mode, self.log_path.name), encoding="utf-8")
        temporary.replace(self.report_path)
        return self.report_path


def esc(value):
    return html.escape(str(value)) if value is not None else "—"


def render_table(headers, rows, empty):
    heading = "".join(f"<th scope='col'>{esc(column)}</th>" for column in headers)
    body = []
    for highlighted, values in rows:
        style = " class='flagged'" if highlighted else ""
        cells = "".join(f"<td>{esc(value)}</td>" for value in values)
        body.append(f"<tr{style}>{cells}</tr>")
    if not body:
        body.append(f"<tr><td colspan='{len(headers)}'>{esc(empty)}</td></tr>")
    return (
        "<div class='table-scroll'><table>"
        f"<thead><tr>{heading}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"
    )


def render_report(rows, mode, log_name):
    event_totals = Counter(row["event"] for row in rows)
    action_totals = Counter(row.get("action") for row in rows)
    counter = next((row["count"] for row in rows if row.get("action") == "drops_confirmed"), None)
    captured = event_totals["tcp_syn"] + event_totals["icmp_echo"]
    metrics = [
        ("Packet observations", captured),
        ("TCP connections accepted", event_totals["tcp_connected"]),
        ("Detection alerts", event_totals["alert"]),
        ("Blocks applied", action_totals["block_applied"]),
        ("Firewall drops confirmed", counter if counter is not None else "Unavailable"),
    ]
    cards = "".join(f"<div><dt>{esc(label)}</dt><dd>{esc(value)}</dd></div>" for label, value in metrics)

    blocks = []
    timeline = []
    for row in rows:
        if row.get("action") in SUSPICIOUS_ACTIONS:
            blocks.append((True, (
                row["timestamp"], row.get("source"), row["action"],
                row.get("duration_seconds"), row.get("elapsed_seconds"),
                row.get("reason"), row.get("detail"),
            )))
        details = [row.get("reason"), row.get("detail")]
        if row.get("retransmission"):
            details.append("TCP SYN retransmission")
        if row.get("count") is not None and row.get("reason") is None:
            details.append(f"Count: {row['count']}")
        timeline.append((row.get("suspicious", False), (
            row["timestamp"], row["event"], row.get("source"), row.get("destination"),
            row.get("protocol"), row.get("port"), row.get("action"),
            " · ".join(value for value in details if value) or None,
        )))

    block_table = render_table(
        ["UTC time", "Source IP", "Outcome", "Configured seconds", "Elapsed seconds", "Reason", "Details"],
        blocks, "No firewall actions during this run.",
    )
    event_table = render_table(
        ["UTC time", "Event", "Source IP", "Destination IP", "Protocol", "Port", "Action", "Details"],
        timeline, "No events during this run.",
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CY-367 Honeypot Report</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin:0; background:#f3f5f9; color:#15233a; font:15px/1.55 system-ui,sans-serif; }}
  main {{ max-width:1440px; margin:auto; padding:clamp(16px,3vw,40px); }}
  header {{ background:#142846; color:white; border-radius:14px; padding:clamp(20px,4vw,36px); }}
  h1 {{ margin:0; letter-spacing:-.025em; line-height:1.1; }}
  header p {{ color:#d2e0f3; margin:8px 0 0; }}
  a {{ color:#16498a; overflow-wrap:anywhere; }}
  dl {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }}
  dl div {{ padding:12px 16px; background:white; border:1px solid #d9e0eb; border-radius:10px; }}
  dt {{ color:#3b4e69; }}
  dd {{ margin:0; font-size:1.45rem; font-weight:650; }}
  h2 {{ margin:28px 0 9px; font-size:1.18rem; }}
  .table-scroll {{ overflow:auto; background:white; border:1px solid #d9e0eb; border-radius:10px; }}
  table {{ width:100%; border-collapse:collapse; text-align:left; }}
  th,td {{ padding:9px 12px; border-bottom:1px solid #e4e9f2; vertical-align:top; }}
  th {{ background:#e9eef7; white-space:nowrap; }}
  td:first-child {{ white-space:nowrap; font-variant-numeric:tabular-nums; }}
  tr.flagged {{ background:#fff0eb; color:#761f15; }}
  tr.flagged td:first-child {{ box-shadow:inset 3px 0 #a33827; }}
  .note {{ color:#394a65; }}
</style>
</head>
<body>
<main>
<header>
  <h1>CY-367 Honeypot Report</h1>
  <p>Damon Wilson · {esc(mode)}</p>
</header>
<dl>{cards}</dl>
<p class="note">Highlighted rows show suspected probing or firewall activity related to it.
 The firewall counter totals drops by this program's rule. A packet marked
 <code>source_block_active</code> was observed while a block was active.</p>
<p><a href="{esc(log_name)}">Open the JSON Lines audit log</a></p>
<h2>Temporary blocks and proposed actions</h2>
{block_table}
<h2>Event timeline</h2>
{event_table}
</main>
</body>
</html>
"""
