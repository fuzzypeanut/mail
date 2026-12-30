"""PRD 0099: a receiver of mail reads the parts of a delivery at the running service (tests/run.sh, reading_parts).

The checks are the platform's conformance kit for fp.mail.receiver, taken from the platform and not copied. The kit asks for
calls that no Gateway lets through, such as one with another grant, so it needs a stand-in for the platform. That is this
program, on the name "services". TEST FIXTURE ONLY. It answers

- the verification of a call, once for each token and only for the very request the token was made for,
- the state of the one grant and the call by that grant, in place of the private Gateway and of a receiver,

and gives every other question to the real Authorization. It checks Mail's proofs: signature, claims, digest and single use.
It proves that Mail asks correctly, and not that the platform answers so."""
import base64
import hashlib
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from mail_receiver import INTERFACE, Answer, Call, check_deliveries, check_parts

import mail

ORGANIZATION, RECEIVER, DESTINATION, GRANT = "org-routing", "test.fuzzypeanut.receiver", "queue-a", str(uuid4())
PLUGIN = "org.fuzzypeanut.mail"
VERIFY, STATES, DELIVER = "/api/v1/authorization/service-calls/verify", "/internal/v1/services/grants/state", f"/internal/v1/services/grants/{GRANT}/deliveries"
AUTHORIZATION = "https://fp-client:8443"

lock = threading.Lock()
tokens, used, sent, wrong = {}, set(), [], []


def digest(data):
    return mail.encoded(hashlib.sha256(data).digest())


def decoded(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def signed(proof):
    message, signature = proof.rsplit(".", 1)
    with tempfile.TemporaryDirectory() as work:
        Path(work, "message").write_text(message)
        Path(work, "signature").write_bytes(decoded(signature))
        return subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(mail.root / "readiness.pub"),
                               "-in", f"{work}/message", "-sigfile", f"{work}/signature"], capture_output=True).returncode == 0


def problem_of(header, scope, command):
    """What is wrong with Mail's own proof, or None."""
    try:
        proof = header.removeprefix("Bearer ")
        claims, now = json.loads(decoded(proof.split(".")[1])), time.time()
        if (claims["iss"], claims["sub"], claims["aud"], claims["scope"]) != (mail.WORKLOAD, mail.WORKLOAD, "fp.authorization", scope):
            return "issuer, audience or scope"
        if not (claims["iat"] == claims["nbf"] <= now + 1 and now < claims["exp"] <= claims["iat"] + 5):
            return "time"
        if claims["command_digest"] != command:
            return "command digest"
        if not signed(proof):
            return "signature"
        with lock:
            if claims["jti"] in used:
                return "used before"
            used.add(claims["jti"])
    except (AttributeError, KeyError, ValueError, IndexError, TypeError):
        return "form"
    return None


class Platform(BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == VERIFY:
            return self.verify(data)
        if self.path.startswith("/internal/v1/services/"):
            return self.gateway(data)
        self.pass_on(data)

    def do_GET(self):
        self.pass_on(None)

    def fault(self, what):
        with lock:
            wrong.append(what)

    def verify(self, data):
        problem = problem_of(self.headers.get("Authorization"), "authorization:service-check", digest(data))
        if problem:
            self.fault(f"the proof of a verification: {problem}")
            return self.answer(401, {"code": "UNAUTHENTICATED"})
        asked = json.loads(data)
        with lock:
            request, call = tokens.pop(asked.get("token"), (None, None))
        if request == "unavailable":
            return self.answer(503, {"code": "UNAVAILABLE"})
        if request is None:
            return self.answer(403, {"code": "FORBIDDEN"})
        if asked != {"token": asked["token"], **request}:
            self.fault("a verification for something else than the request")
            return self.answer(403, {"code": "FORBIDDEN"})
        self.answer(200, call)

    def gateway(self, data):
        stated = self.headers.get("X-FP-Content-Digest", "")
        command = "\n".join(("fp.service-call.v1", self.command, self.path, stated, "", self.headers.get("X-FP-Parent-Call", "")))
        problem = problem_of(self.headers.get("Authorization"), "authorization:service-call", digest(command.encode()))
        if problem or stated != digest(data) or "X-FP-Delegation" in self.headers:
            self.fault(f"the proof of a call: {problem or 'content digest or delegation'}")
            return self.answer(401, {"class": "retry", "code": "PROOF_INVALID"}, "platform")
        if self.path == STATES:
            grant = dict(state="valid", revision=1, consumer=PLUGIN, provider=RECEIVER, interface=INTERFACE, major=1, destinationId=DESTINATION, directions=["call", "return"])
            return self.answer(200, {"applicationActive": True, "grants": [
                {"grantId": asked, **(grant if asked == GRANT else {"state": "unknown", "reason": "GRANT_UNKNOWN"})} for asked in json.loads(data)["grantIds"]]}, "platform")
        if self.path != DELIVER:
            self.fault(f"an unknown call {self.path}")
            return self.answer(403, {"class": "refused", "code": "OPERATION_UNKNOWN"}, "platform")
        with lock:
            sent.append(data)
            first = len(sent) == 1
        if first:  # The receiver has it, and its answer is lost.
            self.close_connection = True
            return
        self.answer(200, {"deliveryId": json.loads(data)["deliveryId"], "disposition": "already-accepted", "reference": "T-1"}, "provider")

    def pass_on(self, data):
        headers = {name: self.headers[name] for name in ("Authorization", "Content-Type", "Accept") if name in self.headers}
        try:
            with urlopen(Request(AUTHORIZATION + self.path, method=self.command, headers=headers, data=data),
                         context=ssl.create_default_context(cafile=mail.root / "ca.crt"), timeout=10) as answer:
                status, body = answer.status, answer.read()
        except HTTPError as error:
            with error:
                status, body = error.code, error.read()
        self.reply(status, body)

    def answer(self, status, value, by=None):
        self.reply(status, json.dumps(value).encode(), by)

    def reply(self, status, body, by=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if by:
            self.send_header("X-FP-Service-Result", by)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def ask(method, operation, body=b"", token=None, member=None):
    """One request to the return route, as the Gateway forwards it: with a token, and only for a member with a delegation."""
    tls = ssl.create_default_context(cafile=mail.root / "ca.crt")
    tls.load_cert_chain(mail.root / "tls.crt", mail.root / "tls.key")
    headers = {} if token is None else {"X-FP-Service-Call": token}
    if member:
        headers["Authorization"] = "Bearer " + mail.token(ORGANIZATION, member, route="receiver")
    try:
        answer = urlopen(Request(mail.base + "/receiver" + operation, method=method, headers=headers, data=body or None), context=tls, timeout=60)
    except HTTPError as error:
        answer = error
    with answer:
        return Answer(answer.status, dict(answer.headers.items()), answer.read())


def issue(call):
    """A token for this request, and what the verification answers for it."""
    value = secrets.token_urlsafe(32)
    grant = None if call.for_member else dict(grantId=call.grant, revision=1, destinationId=call.destination, direction=call.direction)
    with lock:
        tokens[value] = (dict(method=call.method, operation=call.operation, contentDigest=digest(call.body)),
                         dict(callId=str(uuid4()), depth=1, organizationId=call.organization, callerPluginId=call.caller, interface=call.interface,
                              major=call.major, memberId=mail.alice_actor if call.for_member else None, grant=grant))
    return value


def by_grant(call):
    return ask(call.method, call.operation, call.body, issue(call), mail.alice_actor if call.for_member else None)


def without_token(method, operation, body, member):
    return ask(method, operation, body, member=mail.alice_actor if member else None)


def until(what, seconds, found):
    for _ in range(seconds):
        if (value := found()):
            return value
        time.sleep(1)
    raise AssertionError(f"no {what} within {seconds} seconds")


def main():
    server = ThreadingHTTPServer(("0.0.0.0", 8443), Platform)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/mailserver/services.crt", "/mailserver/services.key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    mail.answering()

    # An administrator connects the mailbox and activates its route. The real Authorization decides about each request.
    olivia = dict(who=mail.other_actor, org=ORGANIZATION)
    version = lambda item: {"If-Match": f'"{item["revision"]}"'}
    address = "route5@example.test"
    mailbox = mail.api("POST", "/routing/mailboxes", dict(displayName="Support", email=address, provider="fixture", username=address, password="perf-secret"), **olivia, expected=201)
    route = mail.api("POST", "/routing/routes", dict(mailbox=mailbox["id"], route=dict(provider=RECEIVER, interfaceMajor=1, destination=DESTINATION,
                     mailboxCopy=False, attachments=True)), **olivia, expected=201)
    where = dict(params={"id": route["id"]}, **olivia)
    route = mail.api("POST", "/routing/routes/activate", dict(grant=GRANT), headers=version(route), **where)
    assert (route["state"], route["blockedCode"]) == ("active", None), route

    # Text and attachment are longer than one piece may be, or than what goes along.
    message = EmailMessage()
    message["From"], message["To"], message["Subject"], message["Message-ID"] = "alice@example.test", address, "Synthetic parts", f"<{uuid4()}@example.test>"
    message.set_content("".join(f"Line {n:06d} with an é\n" for n in range(50_000)))
    message.add_alternative("<p>Synthetic <b>HTML</b></p>", subtype="html")
    files = [os.urandom(2_500_000), b"a,b\n"]
    message.add_attachment(files[0], maintype="application", subtype="octet-stream", filename="large.bin")
    message.add_attachment(files[1], maintype="text", subtype="csv", filename="small.csv")
    mail.smtp_send("alice", message)
    until("delivery", 180, lambda: sent)
    delivery = json.loads(sent[0])
    assert delivery["text"]["truncated"] and delivery["text"]["bytes"] > 1024 * 1024, "the text was to be longer than what goes along"
    assert sorted((item["size"], item["sha256"]) for item in delivery["attachments"]) == sorted((len(data), hashlib.sha256(data).hexdigest()) for data in files)

    # The answer of the receiver was lost, and it reads the parts before the repeat.
    check_parts(by_grant=by_grant, without_token=without_token, delivery=delivery, grant=GRANT, provider=RECEIVER, destination=DESTINATION, organization=ORGANIZATION)
    call = Call(method="GET", operation=f"/deliveries/{delivery['deliveryId']}/parts/text?offset=0&length=4", destination=DESTINATION, organization=ORGANIZATION,
                caller=RECEIVER, grant=GRANT, direction="return")
    status = lambda answer: (answer.status, json.loads(answer.body)["code"])
    token = issue(call)
    first = ask("GET", call.operation, token=token)
    assert (first.status, first.body) == (200, b"Line"), first.status
    assert status(ask("GET", call.operation, token=token)) == (403, "CALL_DENIED"), "a token worked twice"
    assert status(ask("GET", call.operation, token=issue(call), member=mail.alice_actor)) == (403, "CALL_DENIED"), "a call by grant came with a member's delegation"
    for changes in (dict(organization="org-first"), dict(caller="test.fuzzypeanut.other"), dict(destination="queue-b")):
        assert status(by_grant(Call(**{**vars(call), **changes}))) == (404, "PART_UNKNOWN"), changes
    value = secrets.token_urlsafe(32)
    with lock:
        tokens[value] = ("unavailable", None)
    assert status(ask("GET", call.operation, token=value)) == (503, "MAIL_UNAVAILABLE"), "without an answer of Authorization nothing is decided"

    accepted = lambda: [item for item in mail.api("GET", "/routing/deliveries", params={"route": route["id"]}, **olivia)["items"] if item["status"] == "accepted"]
    done = until("accepted repeat", 180, accepted)
    assert [(item["id"], item["reference"]) for item in done] == [(delivery["deliveryId"], "T-1")] and len(sent) == 2, (done, len(sent))
    assert json.loads(sent[1])["deliveryId"] == delivery["deliveryId"], "the second delivery is another one"
    check_deliveries(sent)
    assert not wrong, wrong

    current = next(item for item in mail.api("GET", "/routing/routes", **olivia)["items"] if item["id"] == route["id"])
    mail.api("DELETE", "/routing/routes", headers=version(current), **where)
    current = next(item for item in mail.api("GET", "/routing/mailboxes", **olivia)["items"] if item["id"] == mailbox["id"])
    mail.api("DELETE", "/routing/mailboxes", params={"id": mailbox["id"]}, headers=version(current), **olivia)
    print("PASS PRD 0099 with a stand-in for the platform's calls: a new message went to the receiver, its lost answer was followed by the same delivery and one "
          "acceptance; the receiver read text, HTML and attachments in pieces at the running service, and a used token, a member, another grant, application, "
          "destination or organization got nothing")


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        # Often the reason: what Mail asked wrongly.
        print("The stand-in found wrong:", wrong, file=sys.stderr, flush=True)
        raise
