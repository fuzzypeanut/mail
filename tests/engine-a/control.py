"""What an agent of Engine A answers on its control port, asked from inside the test network without Mail's code
(PRD 0093, order step 8, 8c). Test code only; standard library only.

usage: python -I control.py KEYS HOST...
  KEYS holds control-ca/ca.pem and control/{mail,stranger,outsider}/{cert,key}.pem as tool.py keys makes them.
  HOST is postfix, dovecot or rspamd, optionally as PROGRAM=ADDRESS.

For each agent: Mail's certificate gets a report; a certificate of the same authority under another name, a
certificate under Mail's name from another authority, and no certificate at all, get no answer; something that is
not one of the agent's verbs, with Mail's certificate, is refused as malformed and nothing is run.

Then slow peers (review of PR 46, finding D). The agent gives a connection 10 seconds to finish its handshake and
holds at most 8 at once. With 7 peers connected that say nothing or send one byte a second, Mail's report is still
answered within 5 seconds of first being asked (a renewal of the lease, which is Mail as well, may hold the eighth
place for a moment; the report is then closed at once and asked again, and the 5 seconds run on); with all 8 places taken Mail gets no answer at once (so a revocation is not confirmed:
closed, not open); every slow peer is closed within 15 seconds of connecting, however it dribbles; and after that
Mail is answered again.
"""
import json, socket, ssl, struct, sys, time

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


PLACES, HANDSHAKE, ANSWERED_WITHIN, CLOSED_WITHIN = 8, 10, 5, 15


class Slow:
    """A peer that connects and never finishes a handshake: silent, or one byte of a TLS record a second."""

    def __init__(self, address, dribbles):
        self.socket, self.dribbles, self.began, self.closed = socket.create_connection((address, PORT), timeout=20), dribbles, time.monotonic(), None
        self.socket.setblocking(False)
        self.next = self.began

    def step(self):
        if self.closed is not None:
            return
        now = time.monotonic()
        try:
            if self.dribbles and now >= self.next:
                self.socket.send(b"\x16")
                self.next = now + 1
            if self.socket.recv(64) == b"":
                self.closed = now - self.began
        except BlockingIOError:
            pass
        except OSError:
            self.closed = now - self.began
        if self.closed is not None:
            self.socket.close()


def timed(program, address):
    began = time.monotonic()
    answer = ask(program, address, "mail", b'{"verb":"report"}')
    return answer, time.monotonic() - began


def slow_peers(program, address, failed):
    peers = [Slow(address, index % 2 == 1) for index in range(PLACES - 1)]
    # Whoever renews the lease (the harness's keeper, once a second, for a moment each time) is Mail too and takes
    # the last place while it is answered. A report that meets it is closed at once and asked again: what is held is
    # that Mail has its answer within ANSWERED_WITHIN seconds of first asking, beside the slow peers.
    began, asked = time.monotonic(), 0
    while True:
        answer, _ = timed(program, address)
        asked += 1
        took = time.monotonic() - began
        if answer is not None or took > ANSWERED_WITHIN:
            break
        time.sleep(0.1)
    if asked > 1:
        print("NOTE %s: Mail's report beside %d slow peers was asked %d times (a renewal held the last place)" % (program, len(peers), asked))
    if not answer or answer.get("refused") is not None or took > ANSWERED_WITHIN:
        failed.append("%s: with %d slow peers connected Mail's report took %.1f s: %r" % (program, len(peers), took, answer and answer.get("refused")))
    served = took
    for peer in peers:
        peer.step()
    still = sum(1 for peer in peers if peer.closed is None)
    refused = None
    if still == PLACES - 1:
        peers.append(Slow(address, True))
        time.sleep(0.5)  # the agent has taken the last place before Mail asks
        answer, refused = timed(program, address)
        if answer is not None or refused > ANSWERED_WITHIN:
            failed.append("%s: with every place taken Mail was answered, or waited %.1f s to learn that it is not: %r" % (program, refused, answer))
    else:
        failed.append("%s: %d of %d slow peers were closed before the agent's %d seconds" % (program, PLACES - 1 - still, PLACES - 1, HANDSHAKE))
    while any(peer.closed is None and time.monotonic() - peer.began < CLOSED_WITHIN + 5 for peer in peers):
        for peer in peers:
            peer.step()
        time.sleep(0.05)
    longest = 0.0
    for peer in peers:
        if peer.closed is None or peer.closed > CLOSED_WITHIN:
            failed.append("%s: a peer that %s was %s" % (program, "sent a byte a second" if peer.dribbles else "said nothing",
                          "still connected after %d s" % (CLOSED_WITHIN + 5) if peer.closed is None else "closed only after %.1f s" % peer.closed))
            if peer.closed is None:
                peer.socket.close()
        else:
            longest = max(longest, peer.closed)
    answer, took = timed(program, address)
    if not answer or answer.get("refused") is not None or took > ANSWERED_WITHIN:
        failed.append("%s: after the slow peers Mail's report took %.1f s: %r" % (program, took, answer and answer.get("refused")))
    print("SLOW %s answeredBesideSlowPeers=%.2fs unansweredWhenFull=%s slowPeersClosedWithin=%.1fs" % (program, served, "%.2fs" % refused if refused is not None else "not-reached", longest))


failed = []
for host in hosts:
    program, _, address = host.partition("=")
    address = address or program
    report = ask(program, address, "mail", b'{"verb":"report"}')
    if not report or report.get("refused") is not None or report["state"]["program"] != program or report["state"]["protocol"] != 5:
        failed.append("%s: Mail's certificate got no report: %r" % (program, report))
        continue
    for who in ("stranger", "outsider", None):
        if ask(program, address, who, b'{"verb":"report"}') is not None:
            failed.append("%s: answered %s" % (program, who or "a client without a certificate"))
    for document in (b'{"verb":"run","command":["id"]}', b'{"verb":"report","command":"id"}', b'{"verb":"stage"}', b'["report"]', b"id\n",
                     b'{"verb":"renew"}', b'{"verb":"renew","revision":1,"hash":"' + b"0" * 64 + b'","seconds":86400}', b'{"verb":"lease","seconds":86400}',
                     b'{"verb":"release","message":"ALL"}', b'{"verb":"held","delete":true}', b'{"verb":"mailboxes","path":"/"}', b'{"verb":"fence"}',
                     # What a move asks of the store and of the transport: the other two agents refuse the verb itself.
                     b'{"verb":"contents","mailbox":"../../etc"}', b'{"verb":"send","mailbox":"*"}', b'{"verb":"take","mailbox":"-A","fence":1,"anew":false}',
                     b'{"verb":"deliver","mailbox":"x@y.test","sender":"","content":""}',
                     b'{"verb":"message","message":"-q"}', b'{"verb":"remove","message":"ALL","arrived":1}', b'{"verb":"hold","message":"ALL","arrived":1}'):
        answer = ask(program, address, "mail", document)
        verb = document.split(b'"')[3:4]
        owner = "dovecot" if verb in ([b"contents"], [b"send"], [b"take"], [b"deliver"]) else "postfix" if verb in ([b"message"], [b"remove"], [b"hold"]) else program
        if not answer or answer.get("refused") != ("malformed" if owner == program else "not-this-program") or answer["state"] != report["state"]:
            failed.append("%s: %r was not refused with nothing changed: %r" % (program, document, answer))
    # The lease: a renewal names a revision and nothing else, and one that names another revision than the one in
    # force renews nothing and changes nothing.
    other = json.dumps({"verb": "renew", "revision": 4000000000, "hash": "0" * 64}).encode()
    answer = ask(program, address, "mail", other)
    if not answer or answer.get("refused") != "not-in-force" or answer["state"] != report["state"]:
        failed.append("%s: a renewal of a revision that is not in force was not refused with nothing changed: %r" % (program, answer))
    if not (report["state"]["running"] and report["state"]["leased"]):
        failed.append("%s: the program does not run under a lease although the keeper renews it: %r" % (program, report["state"]))
    slow_peers(program, address, failed)
    state = report["state"]
    print("AGENT %s running=%s intact=%s loaded=%s current=%s staged=%d" % (program, state["running"], state["intact"],
          json.dumps(state["loaded"], sort_keys=True), json.dumps(state["current"], sort_keys=True), len(state["staged"])))
for line in failed:
    print("ERROR " + line)
if failed:
    sys.exit("FAIL %d departures from the agents' closed control link" % len(failed))
print("PASS each of %d agents answers Mail's certificate with its report; answers no certificate of the same authority under another name, "
      "none under Mail's name from another authority and no client without one; and refuses what is not one of its verbs. "
      "Beside %d peers that never finish a handshake it answers Mail within %d s, with all %d places taken it answers nobody, "
      "and it closes each slow peer within %d s. A renewal names a revision and nothing else, and one of a revision that is not in force renews nothing"
      % (len(hosts), PLACES - 1, ANSWERED_WITHIN, PLACES, CLOSED_WITHIN))
