"""A DKIM verifier for the synthetic peer of the Engine A harness (PRD 0093 E-10: "a DKIM signature that the peer
verifies against the test resolver"), the signer the peer uses on its own mail, so that the engine's filter has a
signature to check (owner decision 12), and the small DNS client they and the smoke cases use.

Written for this harness from RFC 6376: rsa-sha256 only, simple and relaxed canonicalization, the first signature of a
message. The public key is asked of one resolver, given by address, and of no other. The RSA operations are done by
the openssl program of the pinned Python image; nothing here implements cryptography. Standard library only.
"""
import base64, hashlib, os, re, socket, struct, subprocess, tempfile

QTYPE = {"A": 1, "MX": 15, "TXT": 16}


def _skip_name(packet, at):
    while True:
        length = packet[at]
        if length == 0:
            return at + 1
        if length & 0xC0:
            return at + 2
        at += 1 + length


def _name(packet, at):
    labels, hops = [], 0
    while True:
        length = packet[at]
        if length == 0:
            return ".".join(labels)
        if length & 0xC0:
            at, hops = ((length & 0x3F) << 8) | packet[at + 1], hops + 1
            if hops > 16:
                raise ValueError("compression loop")
            continue
        labels.append(packet[at + 1:at + 1 + length].decode("ascii"))
        at += 1 + length


def lookup(name, kind, resolver, timeout=5):
    """(rcode, values) from the one resolver given. A: addresses; MX: (preference, host); TXT: joined strings."""
    question = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack(">HH", QTYPE[kind], 1)
    ident = int.from_bytes(os.urandom(2), "big")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(struct.pack(">HHHHHH", ident, 0, 1, 0, 0, 0) + question, (resolver, 53))
        packet, sender = s.recvfrom(8192)
    if sender[0] != resolver or struct.unpack(">H", packet[:2])[0] != ident:
        raise ValueError("an answer that is not the resolver's")
    flags, questions, answers = struct.unpack(">HHH", packet[2:8])
    at = 12
    for _ in range(questions):
        at = _skip_name(packet, at) + 4
    values = []
    for _ in range(answers):
        at = _skip_name(packet, at)
        rtype, _, _, length = struct.unpack(">HHIH", packet[at:at + 10])
        data, start = packet[at + 10:at + 10 + length], at + 10
        at += 10 + length
        if rtype != QTYPE[kind]:
            continue
        if kind == "A":
            values.append(socket.inet_ntoa(data))
        elif kind == "MX":
            values.append((struct.unpack(">H", data[:2])[0], _name(packet, start + 2)))
        else:
            text, i = b"", 0
            while i < len(data):
                text += data[i + 1:i + 1 + data[i]]
                i += 1 + data[i]
            values.append(text.decode("latin1"))
    return flags & 15, values


def _fields(header_block):
    """The header fields in order, each as (name, the whole field without its final CRLF)."""
    fields = []
    for line in header_block.split(b"\r\n"):
        if line[:1] in (b" ", b"\t") and fields:
            fields[-1] = fields[-1] + b"\r\n" + line
        elif line:
            fields.append(line)
    return [(f.split(b":", 1)[0].strip().lower(), f) for f in fields if b":" in f]


def _relaxed_field(field):
    name, value = field.split(b":", 1)
    value = re.sub(rb"[ \t]+", b" ", value.replace(b"\r\n", b"")).strip(b" ")
    return name.strip().lower() + b":" + value


def _body(body, how):
    lines = body.split(b"\r\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if how == "relaxed":
        lines = [re.sub(rb"[ \t]+", b" ", l).rstrip(b" ") for l in lines]
    while lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        return b"" if how == "relaxed" else b"\r\n"
    return b"\r\n".join(lines) + b"\r\n"


def verify(message, resolver):
    """{"result": "pass" | "fail" | "none", "domain", "selector", "reason"} for the first DKIM-Signature of a message
    with CRLF line ends."""
    head, _, body = message.partition(b"\r\n\r\n")
    fields = _fields(head)
    signature = next((f for n, f in fields if n == b"dkim-signature"), None)
    if signature is None:
        return {"result": "none", "reason": "the message has no DKIM-Signature"}
    value = signature.split(b":", 1)[1]
    tags = {}
    for part in value.replace(b"\r\n", b"").split(b";"):
        if b"=" in part:
            k, v = part.split(b"=", 1)
            tags[k.strip().decode()] = v.strip().decode()
    out = {"result": "fail", "domain": tags.get("d"), "selector": tags.get("s")}
    def fail(reason):
        out["reason"] = reason
        return out
    if tags.get("v") != "1" or tags.get("a") != "rsa-sha256" or not all(k in tags for k in ("d", "s", "h", "bh", "b")):
        return fail("not a version 1 rsa-sha256 signature with d, s, h, bh and b")
    how_header, _, how_body = tags.get("c", "simple/simple").partition("/")
    how_body = how_body or "simple"
    if how_header not in ("simple", "relaxed") or how_body not in ("simple", "relaxed"):
        return fail("unknown canonicalization")
    canonical = _body(body, how_body)
    if "l" in tags:
        canonical = canonical[:int(tags["l"])]
    if base64.b64encode(hashlib.sha256(canonical).digest()).decode() != re.sub(r"\s", "", tags["bh"]):
        return fail("the body hash differs")
    signed = [h.strip().lower().encode() for h in tags["h"].split(":")]
    if b"from" not in signed:
        return fail("the From field is not signed")
    remaining, data = list(fields), b""
    for name in signed:
        for i in range(len(remaining) - 1, -1, -1):
            if remaining[i][0] == name:
                field = remaining.pop(i)[1]
                data += (_relaxed_field(field) if how_header == "relaxed" else field) + b"\r\n"
                break
    unsigned = re.sub(rb"(^|;)([ \t\r\n]*b[ \t\r\n]*=)[^;]*", rb"\1\2", value, count=1)
    own = signature.split(b":", 1)[0] + b":" + unsigned
    data += _relaxed_field(own) if how_header == "relaxed" else own
    try:
        rcode, texts = lookup("%s._domainkey.%s" % (tags["s"], tags["d"]), "TXT", resolver)
    except (OSError, ValueError) as failure:
        return fail("the resolver did not answer: %s" % failure)
    key = None
    for text in texts:
        record = dict((p.split("=", 1)[0].strip(), p.split("=", 1)[1].strip()) for p in text.split(";") if "=" in p)
        if record.get("v", "DKIM1") == "DKIM1" and record.get("k", "rsa") == "rsa" and record.get("p"):
            key = re.sub(r"\s", "", record["p"])
    if key is None:
        return fail("the resolver has no key for selector %s of %s (rcode %d)" % (tags["s"], tags["d"], rcode))
    with tempfile.TemporaryDirectory() as work:
        with open(work + "/key.pem", "w") as f:
            f.write("-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % "\n".join(key[i:i + 64] for i in range(0, len(key), 64)))
        with open(work + "/signature", "wb") as f:
            f.write(base64.b64decode(re.sub(r"\s", "", tags["b"])))
        with open(work + "/data", "wb") as f:
            f.write(data)
        check = subprocess.run(["openssl", "dgst", "-sha256", "-verify", work + "/key.pem", "-signature", work + "/signature", work + "/data"],
                               capture_output=True)
    if check.returncode != 0:
        return fail("the signature does not verify with the key the resolver gave")
    out["result"], out["reason"] = "pass", "verified with the key of %s._domainkey.%s from %s" % (tags["s"], tags["d"], resolver)
    return out


def sign(message, domain, selector, key_path, headers=("from", "to", "subject", "date", "message-id")):
    """The message with a DKIM-Signature of domain and selector in front: rsa-sha256, relaxed/relaxed, over the named
    header fields and the whole body. The message has CRLF line ends. The key is a run-time test key."""
    head, _, body = message.partition(b"\r\n\r\n")
    fields = _fields(head)
    present = [name for name in headers if any(n == name.encode() for n, _ in fields)]
    digest = base64.b64encode(hashlib.sha256(_body(body, "relaxed")).digest()).decode()
    value = "v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s; h=%s; bh=%s; b=" % (domain, selector, ":".join(present), digest)
    remaining, data = list(fields), b""
    for name in present:
        for i in range(len(remaining) - 1, -1, -1):
            if remaining[i][0] == name.encode():
                data += _relaxed_field(remaining.pop(i)[1]) + b"\r\n"
                break
    data += _relaxed_field(b"DKIM-Signature: " + value.encode())
    made = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_path], input=data, capture_output=True, check=True).stdout
    return b"DKIM-Signature: " + value.encode() + base64.b64encode(made) + b"\r\n" + message
