"""Minimal UDP DNS responder for authorized local lab exercises."""

from __future__ import annotations

import argparse
import socket
import struct

ANSWERS: dict[str, str] = {
    "lab.local.": "192.168.56.10",
    "localhost.": "127.0.0.1",
}


def _parse_qname(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    hops = 0
    while hops < 32:
        if offset >= len(data):
            raise ValueError("Truncated DNS question name.")
        length = data[offset]
        if length == 0:
            return ".".join(labels) + ".", offset + 1
        if length & 0xC0:
            return "", offset + 2
        end = offset + 1 + length
        if end > len(data):
            raise ValueError("Truncated DNS label.")
        labels.append(data[offset + 1 : end].decode("ascii", errors="replace"))
        offset = end
        hops += 1
    raise ValueError("Too many DNS name labels.")


def _build_response(request: bytes) -> bytes | None:
    if len(request) < 12:
        return None
    txid = request[:2]
    try:
        qname, qend = _parse_qname(request, 12)
    except ValueError:
        return None
    if qend + 4 > len(request):
        return None
    qtype, qclass = struct.unpack("!HH", request[qend : qend + 4])
    question = request[12 : qend + 4]
    ip_addr = ANSWERS.get(qname.lower(), "127.0.0.1") if qtype == 1 else None
    answer_count = 1 if ip_addr else 0
    header = txid + struct.pack("!HHHHH", 0x8180, 1, answer_count, 0, 0)
    if ip_addr is None:
        return header + question
    answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, qclass, 60, 4) + socket.inet_aton(ip_addr)
    return header + question + answer


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve lab DNS answers on 127.0.0.1:53.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=53)
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.host, args.port))
    try:
        while True:
            request, addr = sock.recvfrom(512)
            response = _build_response(request)
            if response is not None:
                sock.sendto(response, addr)
    except KeyboardInterrupt:
        return 0
    finally:
        sock.close()


if __name__ == "__main__":
    raise SystemExit(main())
