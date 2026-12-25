"""What an agent of Engine A answers on its control port, asked from inside the test network without Mail's code
(PRD 0093, order step 8, 8c). Test code only; standard library only.

usage: python -I control.py KEYS HOST...
  KEYS holds control-ca/ca.pem and control/{mail,stranger,outsider}/{cert,key}.pem as tool.py keys makes them.
  HOST is postfix, dovecot or rspamd, optionally as PROGRAM=ADDRESS.

For each agent: Mail's certificate gets a report; a certificate of the same authority under another name, a
certificate under Mail's name from another authority, and no certificate at all, get no answer; something that is
not one of the agent's verbs, with Mail's certificate, is refused as malformed and nothing is run.
"""
import json, socket, ssl, struct, sys

PORT = 2610
keys, hosts = sys.argv[1], sys.argv[2:]


def ask(program, address, who, document):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(keys + "/control-ca/ca.pem")
    if who:
        context.load_cert_chain("%s/control/%s/cert.pem" % (keys, who), "%s/control/%s/key.pem" % (keys, who))
    try:
        with context.wrap_socket(socket.create_connection((address, PORT), timeout=20), server_hostname="%s.agent.mail-engine-a.internal" % program) as tls:
            tls.sendall(struct.pack(">I", len(document)) + document)
            data = b""
            while len(data) < 4:
                more = tls.recv(4 - len(data))
                if not more:
                    return None
                data += more
            (length,) = struct.unpack(">I", data)
            body = b""
            while len(body) < length:
                more = tls.recv(length - len(body))
                if not more:
                    return None
                body += more
            return json.loads(body)
    except (OSError, ssl.SSLError):
        return None


failed = []
for host in hosts:
    program, _, address = host.partition("=")
    address = address or program
    report = ask(program, address, "mail", b'{"verb":"report"}')
    if not report or report.get("refused") is not None or report["state"]["program"] != program or report["state"]["protocol"] != 1:
        failed.append("%s: Mail's certificate got no report: %r" % (program, report))
        continue
    for who in ("stranger", "outsider", None):
        if ask(program, address, who, b'{"verb":"report"}') is not None:
            failed.append("%s: answered %s" % (program, who or "a client without a certificate"))
    for document in (b'{"verb":"run","command":["id"]}', b'{"verb":"report","command":"id"}', b'{"verb":"stage"}', b'["report"]', b"id\n"):
        answer = ask(program, address, "mail", document)
        if not answer or answer.get("refused") != "malformed" or answer["state"] != report["state"]:
            failed.append("%s: %r was not refused as malformed with nothing changed: %r" % (program, document, answer))
    state = report["state"]
    print("AGENT %s running=%s intact=%s loaded=%s current=%s staged=%d" % (program, state["running"], state["intact"],
          json.dumps(state["loaded"], sort_keys=True), json.dumps(state["current"], sort_keys=True), len(state["staged"])))
for line in failed:
    print("ERROR " + line)
if failed:
    sys.exit("FAIL %d departures from the agents' closed control link" % len(failed))
print("PASS each of %d agents answers Mail's certificate with its report; answers no certificate of the same authority under another name, "
      "none under Mail's name from another authority and no client without one; and refuses what is not one of its verbs" % len(hosts))
