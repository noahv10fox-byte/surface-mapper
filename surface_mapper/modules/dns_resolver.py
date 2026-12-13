"""Minimal DNS resolver over UDP (stdlib only)."""

from __future__ import annotations

import random
import socket
import struct

RECORD_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}

TYPE_NAMES = {v: k for k, v in RECORD_TYPES.items()}


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        if len(b) > 63:
            raise ValueError("label too long")
        out += bytes([len(b)]) + b
    out += b"\x00"
    return out


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    original_offset = offset
    while True:
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                original_offset = offset + 2
            offset = ptr
            jumped = True
            continue
        offset += 1
        labels.append(data[offset : offset + length].decode("ascii", "replace"))
        offset += length
    name = ".".join(labels)
    if jumped:
        return name, original_offset
    return name, offset


def query(name: str, rtype: str = "A", server: str = "8.8.8.8", timeout: float = 3.0) -> list[dict]:
    """Return list of answer records: {name, type, ttl, value}."""
    rtype_code = RECORD_TYPES.get(rtype.upper())
    if rtype_code is None:
        raise ValueError(f"unknown record type: {rtype}")

    tid = random.randrange(0, 65536)  # nosec
    flags = 0x0100  # standard query, recursion desired
    header = struct.pack("!HHHHHH", tid, flags, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack("!HH", rtype_code, 1)  # QCLASS IN
    packet = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(4096)
    finally:
        sock.close()

    if len(data) < 12:
        return []
    rid, rflags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    if rid != tid:
        return []
    # skip question section
    offset = 12
    for _ in range(qd):
        _, offset = _decode_name(data, offset)
        offset += 4  # QTYPE + QCLASS

    answers: list[dict] = []
    for _ in range(an):
        rname, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype_val, rclass, ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlen]
        value = _parse_rdata(rtype_val, rdata, data, offset)
        answers.append(
            {
                "name": rname,
                "type": TYPE_NAMES.get(rtype_val, str(rtype_val)),
                "ttl": ttl,
                "value": value,
            }
        )
        offset += rdlen
    return answers


def _parse_rdata(rtype: int, rdata: bytes, full: bytes, offset: int) -> str:
    if rtype == 1:  # A
        return ".".join(str(b) for b in rdata)
    if rtype == 28:  # AAAA
        import ipaddress

        return str(ipaddress.IPv6Address(rdata))
    if rtype in (2, 5):  # NS, CNAME
        name, _ = _decode_name(full, offset)
        return name
    if rtype == 15:  # MX
        if len(rdata) < 2:
            return ""
        pref = struct.unpack("!H", rdata[:2])[0]
        mxname, _ = _decode_name(full, offset + 2)
        return f"{pref} {mxname}"
    if rtype == 16:  # TXT
        txts = []
        i = 0
        while i < len(rdata):
            ln = rdata[i]
            i += 1
            txts.append(rdata[i : i + ln].decode("utf-8", "replace"))
            i += ln
        return " ".join(txts)
    if rtype == 6:  # SOA
        mname, off = _decode_name(full, offset)
        rname, off = _decode_name(full, off)
        if off + 20 <= len(full):
            serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", full[off : off + 20])
            return f"{mname} {rname} serial={serial}"
        return f"{mname} {rname}"
    if rtype == 12:  # PTR
        name, _ = _decode_name(full, offset)
        return name
    return rdata.hex()


def resolve(name: str, server: str = "8.8.8.8", timeout: float = 3.0) -> list[str]:
    """Return list of A/AAAA IP strings for a name (empty if none)."""
    out: list[str] = []
    for rt in ("A", "AAAA"):
        try:
            for r in query(name, rt, server=server, timeout=timeout):
                out.append(r["value"])
        except Exception:  # nosec
            pass
    return out
