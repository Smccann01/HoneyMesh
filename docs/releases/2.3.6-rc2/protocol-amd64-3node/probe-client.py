#!/usr/bin/env python3
"""Run inside hmclient namespace; assert open or blocked on five traffic cases."""
import json
import os
import socket
import struct
import sys
import time

SOURCE = sys.argv[1]
EXPECT = sys.argv[2]
DEST = "10.77.0.1"
TIMEOUT = 1.5


def tcp(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(TIMEOUT)
        client.bind((SOURCE, 0))
        client.connect((DEST, port))
        client.sendall(b"probe")
        return client.recv(64) == f"TCP-{port}-OK".encode()


def udp(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(TIMEOUT)
        client.bind((SOURCE, 0))
        client.sendto(b"probe", (DEST, port))
        return client.recvfrom(64)[0] == f"UDP-{port}-OK".encode()


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    words = struct.unpack("!" + "H" * (len(data) // 2), data)
    total = sum(words)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def icmp():
    identifier = os.getpid() & 0xFFFF
    header = struct.pack("!BBHHH", 8, 0, 0, identifier, 1)
    packet = struct.pack("!BBHHH", 8, 0, checksum(header + b"hmprobe"), identifier, 1) + b"hmprobe"
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as client:
        client.settimeout(TIMEOUT)
        client.bind((SOURCE, 0))
        client.sendto(packet, (DEST, 0))
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            data, address = client.recvfrom(512)
            header_len = (data[0] & 0x0F) * 4
            if address[0] == DEST and len(data) >= header_len + 8:
                kind, _, _, received_id, sequence = struct.unpack("!BBHHH", data[header_len:header_len + 8])
                if kind == 0 and received_id == identifier and sequence == 1:
                    return True
        return False


if EXPECT not in ("open", "blocked"):
    raise SystemExit("expected open or blocked")
results = {}
for name, operation in (
    ("tcp_80", lambda: tcp(80)),
    ("tcp_8448", lambda: tcp(8448)),
    ("udp_53", lambda: udp(53)),
    ("udp_9999", lambda: udp(9999)),
    ("icmp_echo", icmp),
):
    try:
        results[name] = "open" if operation() else "no_reply"
    except socket.timeout:
        results[name] = "no_reply"
    except OSError as error:
        results[name] = f"error:{type(error).__name__}:{error.errno}"
print(json.dumps({"source": SOURCE, "destination": DEST, "expected": EXPECT, "results": results}, sort_keys=True))
if any(value != ("open" if EXPECT == "open" else "no_reply") for value in results.values()):
    raise SystemExit("protocol test failed")
