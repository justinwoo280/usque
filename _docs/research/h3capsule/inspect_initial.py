#!/usr/bin/env python3
"""Capture a probe and independently decode its wire ClientHellos.

Requires aioquic==1.3.0. Initial decryption uses public QUIC Initial secrets;
no TLS key log or account key is needed to decode the capture.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time

from aioquic.buffer import Buffer
from aioquic.quic.crypto import CryptoPair
from aioquic.quic.packet import PARAMS, QuicPacketType, get_retry_integrity_tag, pull_quic_header
from aioquic.tls import CipherSuite, ExtensionType, Group, pull_client_hello


def udp_packet(frame):
    if len(frame) < 14:
        return None
    ether_type = int.from_bytes(frame[12:14], "big")
    offset = 14
    while ether_type in (0x8100, 0x88A8):
        if len(frame) < offset + 4:
            return None
        ether_type = int.from_bytes(frame[offset + 2:offset + 4], "big")
        offset += 4
    if ether_type != 0x0800 or len(frame) < offset + 20:
        return None
    ip = frame[offset:]
    ihl = (ip[0] & 15) * 4
    if ip[0] >> 4 != 4 or ip[9] != 17 or ihl < 20 or len(ip) < ihl + 8:
        return None
    if int.from_bytes(ip[6:8], "big") & 0x3FFF:
        raise ValueError("fragmented outer IPv4 is not supported by this inspector")
    source, destination = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    sport, dport, length = struct.unpack_from("!HHH", ip, ihl)
    return source, sport, destination, dport, ip[ihl + 8:ihl + length]


def capture(args):
    command = args.command
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        raise ValueError("a probe command is required after --")
    done = threading.Event()
    failures = []
    counts = Counter()
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sock.bind((args.interface, 0))
    sock.settimeout(0.1)
    with sock, open(args.pcap, "xb") as output:
        # Classic little-endian pcap, microsecond timestamps, Ethernet link type.
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

        def receive():
            flow = None
            try:
                while not done.is_set():
                    try:
                        frame = sock.recv(65535)
                    except socket.timeout:
                        continue
                    packet = udp_packet(frame)
                    if packet is None:
                        continue
                    source, sport, destination, dport, _ = packet
                    if flow is None and destination == args.endpoint and dport == 443:
                        flow = (source, sport, destination, dport)
                    if flow is None:
                        continue
                    key = (source, sport, destination, dport)
                    if key == flow:
                        direction = "client"
                    elif key == (flow[2], flow[3], flow[0], flow[1]):
                        direction = "server"
                    else:
                        continue
                    now = time.time_ns()
                    output.write(struct.pack("<IIII", now // 10**9, now % 10**9 // 1000, len(frame), len(frame)))
                    output.write(frame)
                    counts[direction] += 1
            except Exception as exc:
                failures.append(exc)

        thread = threading.Thread(target=receive)
        thread.start()
        try:
            result = subprocess.run(command, timeout=args.timeout)
        finally:
            done.set()
            thread.join()
        if failures:
            raise failures[0]
    print(json.dumps({"pcap": args.pcap, "captured_packets": counts, "probe_exit": result.returncode}), file=sys.stderr)
    return result.returncode


def pcap_frames(path):
    with open(path, "rb") as source:
        header = source.read(24)
        if len(header) != 24 or header[:4] != b"\xd4\xc3\xb2\xa1" or struct.unpack_from("<I", header, 20)[0] != 1:
            raise ValueError("expected little-endian Ethernet pcap")
        while raw := source.read(16):
            if len(raw) != 16:
                raise ValueError("truncated pcap record")
            _, _, size, _ = struct.unpack("<IIII", raw)
            frame = source.read(size)
            if len(frame) != size:
                raise ValueError("truncated captured packet")
            yield frame


def crypto_frames(payload):
    buf = Buffer(data=payload)
    while not buf.eof():
        typ = buf.pull_uint_var()
        if typ in (0, 1):  # PADDING, PING
            continue
        if typ in (2, 3):  # ACK, ACK_ECN
            buf.pull_uint_var()  # largest acknowledged
            buf.pull_uint_var()  # ACK delay
            ranges = buf.pull_uint_var()
            buf.pull_uint_var()  # first ACK range
            for _ in range(ranges):
                buf.pull_uint_var()
                buf.pull_uint_var()
            if typ == 3:
                for _ in range(3):
                    buf.pull_uint_var()
        elif typ == 6:  # CRYPTO
            offset, length = buf.pull_uint_var(), buf.pull_uint_var()
            yield offset, buf.pull_bytes(length)
        elif typ in (0x1C, 0x1D):
            return
        else:
            raise ValueError(f"unexpected Initial frame type {typ:#x}")


def enum_name(cls, value):
    try:
        return cls(value).name
    except ValueError:
        return f"unknown_{value:#x}"


def client_hello(message, offset):
    hello = pull_client_hello(Buffer(data=message))
    buf = Buffer(data=message)
    buf.pull_bytes(4 + 2 + 32)
    buf.pull_bytes(buf.pull_uint8())  # session ID
    buf.pull_bytes(buf.pull_uint16())  # cipher suites
    buf.pull_bytes(buf.pull_uint8())  # compression methods
    extension_bytes = buf.pull_bytes(buf.pull_uint16())
    extensions = []
    transport_parameters = []
    ext = Buffer(data=extension_bytes)
    while not ext.eof():
        typ, length = ext.pull_uint16(), ext.pull_uint16()
        value = ext.pull_bytes(length)
        extensions.append({"type": f"{typ:#06x}", "name": enum_name(ExtensionType, typ), "length": length})
        if typ != 0x39:
            continue
        params = Buffer(data=value)
        while not params.eof():
            start = params.tell()
            param_id, size = params.pull_uint_var(), params.pull_uint_var()
            encoded = params.pull_bytes(size)
            name, kind = PARAMS.get(param_id, ("unknown", bytes))
            decoded = encoded.hex()
            if kind is int:
                val = Buffer(data=encoded)
                decoded = val.pull_uint_var()
                if not val.eof():
                    raise ValueError("invalid transport parameter value length")
            elif kind is bool:
                decoded = True
            transport_parameters.append({
                "id": f"{param_id:#x}", "name": name, "value": decoded,
                "wire_hex": value[start:params.tell()].hex(),
            })
    return {
        "crypto_offset": offset,
        "handshake_bytes": len(message),
        "sni": hello.server_name,
        "alpn": hello.alpn_protocols,
        "supported_versions": [f"{v:#06x}" for v in hello.supported_versions or []],
        "cipher_suites": [enum_name(CipherSuite, c) for c in hello.cipher_suites],
        "supported_groups": [f"{v:#06x}" for v in hello.supported_groups or []],
        "key_shares": [{"group": f"{group:#06x}", "name": enum_name(Group, group), "bytes": len(value)} for group, value in hello.key_share or []],
        "extensions": extensions,
        "quic_transport_parameters": transport_parameters,
    }


def decode(args):
    flows = {}
    for frame in pcap_frames(args.pcap):
        udp = udp_packet(frame)
        if udp is None:
            continue
        source, sport, destination, dport, data = udp
        if destination == args.endpoint and dport == 443:
            flow_id = f"{source}:{sport}->{destination}:{dport}"
            from_client = True
        elif source == args.endpoint and sport == 443:
            flow_id = f"{destination}:{dport}->{source}:{sport}"
            from_client = False
        else:
            continue
        while data and data[0] & 0x80:
            buf = Buffer(data=data)
            header = pull_quic_header(buf)
            packet = data[:header.packet_length]
            data = data[header.packet_length:]
            if not from_client:
                if header.packet_type == QuicPacketType.RETRY and flow_id in flows:
                    flow = flows[flow_id]
                    tag = get_retry_integrity_tag(packet[:-16], flow["original_dcid"], header.version)
                    if tag != header.integrity_tag:
                        raise ValueError("invalid QUIC Retry integrity tag")
                    flow["retry_candidates"].add(header.source_cid)
                continue
            if header.packet_type != QuicPacketType.INITIAL:
                continue
            if flow_id not in flows:
                crypto = CryptoPair()
                # Decode the client's packets from the server's perspective.
                crypto.setup_initial(header.destination_cid, is_client=False, version=header.version)
                flows[flow_id] = {
                    "crypto": crypto, "expected_pn": 0, "bytes": {}, "packets": [],
                    "original_dcid": header.destination_cid, "retry_candidates": set(),
                    "retry_applied": False, "key_dcids": [header.destination_cid.hex()],
                }
            flow = flows[flow_id]
            if not flow["retry_applied"] and header.destination_cid in flow["retry_candidates"]:
                flow["crypto"].setup_initial(header.destination_cid, is_client=False, version=header.version)
                flow["key_dcids"].append(header.destination_cid.hex())
                flow["retry_applied"] = True
            _, payload, pn = flow["crypto"].decrypt_packet(packet, buf.tell(), flow["expected_pn"])
            flow["expected_pn"] = max(flow["expected_pn"], pn + 1)
            flow["packets"].append(pn)
            for offset, fragment in crypto_frames(payload):
                for i, value in enumerate(fragment, offset):
                    if i in flow["bytes"] and flow["bytes"][i] != value:
                        raise ValueError("overlapping CRYPTO data differs")
                    flow["bytes"][i] = value
    result = []
    for flow_id, flow in flows.items():
        count = 0
        while count in flow["bytes"]:
            count += 1
        if count != len(flow["bytes"]):
            raise ValueError("capture has a gap in Initial CRYPTO data")
        stream = bytes(flow["bytes"][i] for i in range(count))
        offset, hellos = 0, []
        while offset < len(stream):
            size = 4 + int.from_bytes(stream[offset + 1:offset + 4], "big")
            message = stream[offset:offset + size]
            if len(message) != size:
                raise ValueError("incomplete TLS handshake message")
            if message[0] == 1:
                hellos.append(client_hello(message, offset))
                Path(args.pcap + f".clienthello-{len(hellos)}.bin").write_bytes(message)
            offset += size
        result.append({"flow": flow_id, "initial_packet_numbers": flow["packets"], "initial_key_dcids": flow["key_dcids"], "client_hellos": hellos})
    if not result or not any(r["client_hellos"] for r in result):
        raise ValueError("no client Initial ClientHello was found")
    print(json.dumps(result, indent=2))
    return 0


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    cap = sub.add_parser("capture")
    cap.add_argument("--interface", default="enp0s6")
    cap.add_argument("--endpoint", default="162.159.198.2")
    cap.add_argument("--pcap", required=True)
    cap.add_argument("--timeout", type=float, default=45)
    cap.add_argument("command", nargs=argparse.REMAINDER)
    dec = sub.add_parser("decode")
    dec.add_argument("pcap")
    dec.add_argument("--endpoint", default="162.159.198.2")
    args = parser.parse_args()
    return capture(args) if args.action == "capture" else decode(args)


if __name__ == "__main__":
    raise SystemExit(main())
