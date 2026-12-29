"""The test resolver of the Engine A harness (PRD 0093, first slice: "a test resolver").

An authoritative server for the synthetic zones in its zone file and for nothing else. It has no upstream and opens
no socket except the one it listens on, so a query can never leave the test network through it. A name inside a
served zone gets its records, or "no such name". Every other name is refused. Every query is written to the query
log, one JSON object per line, which the harness reads to show what was asked.

usage: python -I dns.py ZONE.json QUERY.log [ADDRESS]
The zone file is read again when it changes: {"zones": [...], "failing": [...], "records": {NAME: {"A": [...],
"MX": [[10, HOST]], "TXT": [...]}}}. A served zone that is also listed as failing answers every query with "server
failure", as a zone does whose servers can not be reached. UDP only. Standard library only. Synthetic .test names only.
"""
import json, os, socket, struct, sys

TYPES = {1: "A", 15: "MX", 16: "TXT", 28: "AAAA"}
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, REFUSED = 0, 1, 2, 3, 5


def encode_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".") if label) + b"\0"


def read_question(packet):
    """(name, type, the question's bytes) of the first question. Compression is not valid in a question."""
    labels, at = [], 12
    while True:
        length = packet[at]
        if length == 0:
            break
        if length > 63:
            raise ValueError("compressed name in a question")
        labels.append(packet[at + 1:at + 1 + length].decode("ascii"))
        at += 1 + length
    qtype, qclass = struct.unpack(">HH", packet[at + 1:at + 5])
    if qclass != 1:
        raise ValueError("not class IN")
    return ".".join(labels).lower(), qtype, packet[12:at + 5]


def rdata(kind, value):
    if kind == "A":
        return socket.inet_aton(value)
    if kind == "MX":
        return struct.pack(">H", value[0]) + encode_name(value[1])
    if kind == "TXT":
        data = value.encode()
        return b"".join(bytes([len(data[i:i + 255])]) + data[i:i + 255] for i in range(0, len(data), 255))
    raise ValueError(kind)


def answer(packet, zone):
    """(reply, log entry) for one query packet."""
    ident, flags = struct.unpack(">HH", packet[:4])
    try:
        name, qtype, question = read_question(packet)
    except (ValueError, IndexError, struct.error, UnicodeDecodeError):
        return struct.pack(">HHHHHH", ident, 0x8000 | FORMERR, 0, 0, 0, 0), {"name": None, "type": None, "rcode": "FORMERR", "answers": 0}
    kind = TYPES.get(qtype, str(qtype))
    served = any(name == z or name.endswith("." + z) for z in zone.get("zones", []))
    records = zone.get("records", {}).get(name)
    answers = []
    failing = any(name == z or name.endswith("." + z) for z in zone.get("failing", []))
    if not served:
        rcode = REFUSED
    elif failing:
        rcode = SERVFAIL   # a zone whose servers do not answer: the asker can not tell what it publishes
    elif records is None:
        rcode = NXDOMAIN
    else:
        rcode = NOERROR
        for value in records.get(kind, []):
            data = rdata(kind, value)
            answers.append(b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(data)) + data)
    # A reply, authoritative when the zone is served, recursion never available.
    header = struct.pack(">HHHHHH", ident, 0x8000 | (0x0400 if served else 0) | (flags & 0x0100) | rcode, 1, len(answers), 0, 0)
    names = {NOERROR: "NOERROR", SERVFAIL: "SERVFAIL", NXDOMAIN: "NXDOMAIN", REFUSED: "REFUSED"}
    return header + question + b"".join(answers), {"name": name, "type": kind, "rcode": names[rcode], "answers": len(answers)}


def main(argv):
    zone_path, log_path = argv[1], argv[2]
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind((argv[3] if len(argv) > 3 else "0.0.0.0", 53))
    zone, stamp = {}, None
    with open(log_path, "a", buffering=1) as log:
        while True:
            packet, sender = listener.recvfrom(4096)
            if len(packet) < 12 or packet[2] & 0x80:
                continue
            try:
                now = os.stat(zone_path).st_mtime_ns
                if now != stamp:
                    with open(zone_path) as f:
                        zone, stamp = json.load(f), now
            except (OSError, ValueError):
                pass   # a zone file that is being replaced: answer from the last one read
            reply, entry = answer(packet, zone)
            entry["from"] = sender[0]
            log.write(json.dumps(entry, sort_keys=True) + "\n")
            listener.sendto(reply, sender)


if __name__ == "__main__":
    main(sys.argv)
