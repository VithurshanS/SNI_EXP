#!/usr/bin/env python3
"""Correlate client.jsonl, server.jsonl, and optional tshark PCAP dissection."""

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
from typing import Dict, List, Optional


REQUIRED_COLUMNS = [
    "Destination IP",
    "Destination port",
    "SNI",
    "TLS version",
    "Handshake status",
    "Certificate validation",
    "Connection time",
    "Message delivery",
    "ACK reception",
    "RTT",
    "Packet capture",
]


def load_jsonl(path: str) -> List[dict]:
    records: List[dict] = []
    if not path or not os.path.exists(path):
        return records
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def extract_pcap_snis(pcap_path: str) -> List[str]:
    if not pcap_path or not os.path.exists(pcap_path):
        return []
    if not shutil.which("tshark"):
        return []
    cmd = [
        "tshark",
        "-r",
        pcap_path,
        "-o",
        "tcp.desegment_tcp_streams:TRUE",
        "-Y",
        "tls.handshake.type == 1",
        "-T",
        "fields",
        "-e",
        "tls.handshake.extensions_server_name",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def build_rows(
    client_logs: List[dict],
    server_logs: List[dict],
    pcap_path: str,
) -> List[Dict[str, str]]:
    server_by_id: Dict[str, dict] = {}
    for rec in server_logs:
        mid = rec.get("msg_id", "")
        if mid:
            server_by_id[mid] = rec

    pcap_snis = extract_pcap_snis(pcap_path)
    pcap_display = pcap_path if pcap_path else "-"
    if pcap_snis:
        pcap_display = f"{pcap_path} (SNIs: {','.join(pcap_snis)})"

    rows: List[Dict[str, str]] = []
    for c in client_logs:
        mid = c.get("msg_id", "")
        srv = server_by_id.get(mid)
        msg_delivered = bool(srv and srv.get("msg_received"))

        rows.append(
            {
                "Destination IP": str(c.get("dest_ip", "")),
                "Destination port": str(c.get("dest_port", "")),
                "SNI": str(c.get("sni", "")),
                "TLS version": str(c.get("tls_version") or "-"),
                "Handshake status": "success" if c.get("tls_handshake_ok") else "failure",
                "Certificate validation": (
                    "pass"
                    if c.get("cert_verify_ok")
                    else f"fail ({c.get('cert_verify_result', 'unknown')})"
                ),
                "Connection time": f"{c.get('conn_ms', 0.0):.3f} ms",
                "Message delivery": "true" if msg_delivered else "false",
                "ACK reception": "true" if c.get("ack_received") else "false",
                "RTT": f"{c.get('app_rtt_ms', 0.0):.3f} ms" if c.get("ack_received") else "-",
                "Packet capture": pcap_display,
            }
        )
    return rows


def print_markdown_table(rows: List[Dict[str, str]]) -> None:
    if not rows:
        print("No client records found.")
        return
    print("| " + " | ".join(REQUIRED_COLUMNS) + " |")
    print("|" + "|".join(["---"] * len(REQUIRED_COLUMNS)) + "|")
    for row in rows:
        print("| " + " | ".join(row[col] for col in REQUIRED_COLUMNS) + " |")


def write_csv(rows: List[Dict[str, str]], out_csv: str) -> None:
    os.makedirs(os.path.dirname(out_csv) or ".", exist_ok=True)
    with open(out_csv, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=REQUIRED_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Correlate client.jsonl, server.jsonl, and PCAP SNI dissection."
    )
    parser.add_argument("--client-log", default="logs/client.jsonl", help="Path to client JSONL")
    parser.add_argument("--server-log", default="logs/server.jsonl", help="Path to server JSONL")
    parser.add_argument("--pcap", default="", help="Optional path to .pcapng/.pcap file")
    parser.add_argument("--out-csv", default="logs/summary.csv", help="Output CSV summary path")
    args = parser.parse_args()

    client_logs = load_jsonl(args.client_log)
    server_logs = load_jsonl(args.server_log)
    rows = build_rows(client_logs, server_logs, args.pcap)
    print_markdown_table(rows)
    if rows:
        write_csv(rows, args.out_csv)
        print(f"\nWrote {len(rows)} correlated row(s) to {args.out_csv}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
