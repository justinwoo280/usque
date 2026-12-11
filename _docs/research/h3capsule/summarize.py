#!/usr/bin/env python3
"""Summarize probe JSONL and verify peer ACKs in the corresponding qlogs."""

import json
from pathlib import Path
import sys


def summarize(log):
    records = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
    if not records or records[0].get("event") != "start":
        return None
    start = records[0]
    response = next((r for r in records if r["event"] == "connect_response"), {})
    result = next((r for r in records if r["event"] == "summary"), {})
    server = next((r for r in records if r["event"] == "server_settings"), {}).get("settings", {})
    row = {
        "case": log.stem,
        "time": start["time"],
        "endpoint": start["endpoint"],
        "mode": start["mode"],
        "datagrams": start["datagrams"],
        "protocol": start["protocol"],
        "h2_headers": start.get("h2_headers", False),
        "wait": start["wait"],
        "status": response.get("status"),
        "server_extended_connect": server.get("EnableExtendedConnect"),
        "server_h3_datagram": server.get("EnableDatagrams"),
        "response_capsule_protocol": response.get("capsule_protocol"),
        "stats": result.get("stats", {}),
        "connection_error": result.get("connection_error", ""),
        "stream_error": result.get("stream_error", ""),
        "fatal": next((r["error"] for r in records if r["event"] == "fatal"), ""),
    }
    qlogs = list(log.with_name(log.stem + "-qlog").glob("*.sqlog"))
    if len(qlogs) != 1:
        row["qlog_error"] = f"expected one qlog, found {len(qlogs)}"
        return row
    parts = [part for part in qlogs[0].read_text().split("\x1e") if part.strip()]
    events = []
    truncated_tail = False
    for i, part in enumerate(parts):
        try:
            events.append(json.loads(part))
        except json.JSONDecodeError:
            if i != len(parts) - 1:
                raise
            truncated_tail = True
    sent = []
    acked_ranges = []
    h3_sent = h3_received = datagrams_sent = datagrams_received = 0
    stream_id = response.get("stream_id", 0)
    for event in events:
        name, data = event.get("name"), event.get("data", {})
        header = data.get("header", {})
        frame_type = data.get("frame", {}).get("frame_type")
        if name == "http3:frame_created" and frame_type == "data":
            h3_sent += 1
        if name == "http3:frame_parsed" and frame_type == "data":
            h3_received += 1
        if name == "http3:datagram_created":
            datagrams_sent += 1
        if name == "http3:datagram_parsed":
            datagrams_received += 1
        if header.get("packet_type") != "1RTT":
            continue
        for frame in data.get("frames", []):
            # ReadResponse completes before probing: offset zero is the request
            # HEADERS; subsequent ranges on this request stream carry DATA.
            if (name == "transport:packet_sent" and frame.get("frame_type") == "stream"
                    and frame.get("stream_id") == stream_id and frame.get("offset", 0) > 0
                    and frame.get("length", 0) > 0):
                sent.append((header["packet_number"], frame["offset"], frame["length"]))
            if name == "transport:packet_received" and frame.get("frame_type") == "ack":
                acked_ranges.extend(frame["acked_ranges"])
    acknowledged = [s for s in sent if any(a[0] <= s[0] <= a[-1] for a in acked_ranges)]
    row["qlog"] = {
        "file": str(Path(log.stem + "-qlog") / qlogs[0].name),
        "truncated_tail": truncated_tail,
        "h3_data_sent": h3_sent,
        "h3_data_received": h3_received,
        "data_stream_transmissions": len(sent),
        "peer_acked_data_stream_transmissions": len(acknowledged),
        "all_data_stream_transmissions_acked": bool(sent) and len(acknowledged) == len(sent),
        "http_datagrams_sent": datagrams_sent,
        "http_datagrams_received": datagrams_received,
    }
    return row


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: summarize.py RESULTS_DIRECTORY")
    rows = [r for p in sorted(Path(sys.argv[1]).glob("*.jsonl")) if (r := summarize(p))]
    rows.sort(key=lambda r: r["time"])
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
