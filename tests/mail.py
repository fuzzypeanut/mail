"""Mail verification against the real Authorization service, PostgreSQL and a real TLS IMAP/SMTP server.

All identities, credentials and messages are synthetic. Each phase prints PASS lines for the evidence log."""
import base64
import email
import email.policy
import email.utils
import hashlib
import imaplib
import io
import json
import os
from pathlib import Path
import re
import smtplib
import ssl
import subprocess
import sys
import time
from email.message import EmailMessage
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import NAMESPACE_DNS, uuid4, uuid5

root = Path("/fixture")
state_file = root / "mail-state.json"
action = "org.fuzzypeanut.mail.mailbox"
alice_actor = "bffffa2f-48e8-4113-9d7c-d0c24c34b64e"
other_actor = "46de3c9a-04d8-41ce-a54e-dde67e4dcbac"
# A third member of org-first, in no group and without a settings permission (levels_references_groups).
third_actor = "7d1c0e52-3b5e-4a40-9c57-2f4f7a1b6e03"
WORKLOAD = "fp.workload." + "0" * 64
base = "https://client:8080/api/v1/plugins/org.fuzzypeanut.mail"
CA = "/mailserver/ca.crt"
PASSWORDS = {u: f"{u}-secret" for u in ("alice", "bob", "carol", "dave", "erin", "grace", "perf", "crash", "junk")}
# Synthetic members of org-second for the many-accounts load phase, each with its own Dovecot mailbox.
LOAD_ACTORS = [str(uuid5(NAMESPACE_DNS, f"load{n:02d}.example.test")) for n in range(20)]

# What the suite runs against: "greenmail", or "engine-a", the pinned programs of PRD 0093 behind tests/engine-a/provider.py.
PROVIDER = os.environ.get("FP_TEST_PROVIDER", "greenmail")

def greenmail_only(case):
    """Whether to run a case that needs GreenMail itself. With Engine A it is left out, and only if it is listed with its
    reason in tests/engine-a/greenmail-only.txt. The runner fails when a listed case was not met (tests/run.sh)."""
    if PROVIDER == "greenmail":
        return True
    listed = [line.split()[0] for line in Path("/tests/engine-a/greenmail-only.txt").read_text().splitlines() if line.strip() and not line.startswith("#")]
    assert case in listed, f"{case} is not on the list of cases for GreenMail only"
    with (root / "greenmail-only-met").open("a") as met:
        met.write(case + "\n")
    print(f"GREENMAIL-ONLY {case}: not run with {PROVIDER} (tests/engine-a/greenmail-only.txt)")
    return False

def write(name, value):
    (root / name).write_text(value if isinstance(value, str) else json.dumps(value))

def load_state():
    return json.loads(state_file.read_text()) if state_file.exists() else {}

def save_state(**values):
    state = load_state()
    state.update(values)
    state_file.write_text(json.dumps(state))

def run(*args):
    return subprocess.check_output(args, cwd=root)

def resource(org):
    return dict(organizationId=org, owner="org.fuzzypeanut.mail", type="platform.route", id="mailbox", capabilityVersion="1.0.0")

# The platform's settings permissions (PRD 0066). An application asks Authorization for one of them with the member's
# route delegation; each is granted separately, on the organization itself.
SETTINGS = dict(server="platform.settings.server.manage", organization="platform.settings.organization.manage", diagnose="platform.settings.diagnose")

def settings_policy(org, members, grants):
    """policy() with the named settings permissions for some members. The groups exist, with nobody in them, as after the
    group phases."""
    granted = policy(org, members)
    granted["groups"] = {"mail-team": {}, "other-team": {}}
    granted["organization"] = {"allow": [action, *SETTINGS.values()]}
    place = dict(organizationId=org, owner="fp.authorization", type="platform.organization", id=org, capabilityVersion="1.0.0")
    for who, names in grants.items():
        granted["members"][who]["scopes"] = {"allow": [action, *(SETTINGS[name] for name in names)]}
        granted["entitlements"] += [dict(actorId=who, action=SETTINGS[name], effect="allow", resource=place) for name in names]
    return granted

def policy(org, members):
    # Recipient discovery (contracts/recipient-discovery/v1.md): members are visible in the sharing directory.
    return dict(organization={"allow": [action]}, groups={},
                members={who: {"scopes": {"allow": [action]}} for who in members},
                entitlements=[dict(actorId=who, action=action, effect="allow", resource=resource(org)) for who in members],
                sharing_directory={"visibleAccounts": list(members), "visibleGroups": {"mail-team": "Mail team", "other-team": "Other team"}})

# The application's roles are named as the deployment controller names a plugin's: <database>_m and <database>_r.
def role_name(service, role):
    return {"migration": "m", "runtime": "r"}[role] if service == "mail" else role


def prepare():
    for service, position in (("authorization", "first"), ("mail", "second")):
        for role in ("migration", "runtime"):
            password = (root / f"{position}-{role}").read_text().strip()
            write(f"{service}-{role}", f"postgresql://fp_{service}_{role_name(service, role)}:{password}@postgres/fp_{service}?sslrootcert=/fixture/ca.crt")
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", "issuer.pem")
    run("openssl", "pkey", "-in", "issuer.pem", "-pubout", "-out", "issuer.pub")
    run("openssl", "genpkey", "-algorithm", "ED25519", "-outform", "DER", "-out", "readiness.pk8")
    run("openssl", "pkey", "-inform", "DER", "-in", "readiness.pk8", "-pubout", "-out", "readiness.pub")
    write("trust", {"fixture-issuer": {"public_key_file": "/run/fp/issuer.pub", "scopes": ["authorization:check"]},
                    WORKLOAD: {"public_key_file": "/run/fp/readiness.pub", "scopes": ["authorization:sharing-directory", "authorization:application-access"]}})
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", "sharing-identity.key")
    (root / "sharing-cursor.key").write_bytes(os.urandom(32))
    write("sharing-admission.json", [dict(issuer=WORKLOAD, route=resource(org), action=action, resourceType="mailbox", groupIds=["mail-team"])
                                     for org in ("org-first", "org-second")])
    # Every member has a name, as in Identity. The platform denies background work for an account that Identity does not know.
    write("identity-names.json", {alice_actor: "Alice Example", other_actor: "Olivia Other", **{who: f"Load {n:02d}" for n, who in enumerate(LOAD_ACTORS)}})
    write("ceiling", {"allow": [action, *SETTINGS.values()]})
    # PRD 0067: Alice administers the server (org-first is the installation's administrative organization) and both
    # organizations, and may diagnose; Olivia administers only org-first. The withdrawn policy keeps both as members of Mail.
    write("policy-org-first-settings", settings_policy("org-first", [alice_actor, other_actor], {alice_actor: list(SETTINGS), other_actor: ["organization"]}))
    # A second server administrator, for the confirmation of a server limit.
    write("policy-org-first-settings-two", settings_policy("org-first", [alice_actor, other_actor], {alice_actor: list(SETTINGS), other_actor: list(SETTINGS)}))
    # One permission each: Alice may only change the server's settings, Olivia may only diagnose.
    write("policy-org-first-settings-single", settings_policy("org-first", [alice_actor, other_actor], {alice_actor: ["server"], other_actor: ["diagnose"]}))
    # Olivia is in mail-team and both may diagnose; a third member is in no group.
    grouped = settings_policy("org-first", [alice_actor, other_actor, third_actor], {alice_actor: list(SETTINGS), other_actor: list(SETTINGS)})
    grouped["members"][other_actor]["groupIds"] = ["mail-team"]
    write("policy-org-first-settings-groups", grouped)
    write("policy-org-first-settings-withdrawn", settings_policy("org-first", [alice_actor, other_actor], {}))
    write("policy-org-second-settings", settings_policy("org-second", [alice_actor], {alice_actor: list(SETTINGS)}))
    write("policy-org-first", policy("org-first", [alice_actor, other_actor]))
    write("policy-org-first-revoked", policy("org-first", [other_actor]))
    write("policy-org-second", policy("org-second", [alice_actor]))
    write("policy-org-second-load", policy("org-second", [alice_actor, *LOAD_ACTORS]))
    # B-13 in the performance suite: Alice sets the server's and org-second's blocked senders.
    write("policy-org-second-load-settings", settings_policy("org-second", [alice_actor, *LOAD_ACTORS], {alice_actor: list(SETTINGS)}))
    # Scoped group membership (Calendar Increment 2 Authorization contract): mail-team is admitted for Mail.
    for name, groups in (("policy-org-first-groups", ["mail-team"]), ("policy-org-first-groups-withdrawn", [])):
        grouped = policy("org-first", [alice_actor, other_actor])
        grouped["groups"] = {"mail-team": {}, "other-team": {}}
        grouped["members"][other_actor]["groupIds"] = groups
        write(name, grouped)
    group_admission()
    write("gateway-ca.crt", (root / "ca.crt").read_text())
    write("application.json", dict(databaseUrl=(root / "mail-runtime").read_text(),
                                   authorizationOrigin="https://fp-client:8443", workloadIdentity=WORKLOAD))
    ca = (root / "ca.crt").read_text()
    endpoint = lambda host, port, security: dict(host=host, port=port, security=security)
    write("mail-destinations.json", dict(allowPublicHosts=True, providers=[
        dict(id="fixture", name="Fixture Mail", imap=endpoint("mail", 3993, "tls"), smtp=endpoint("mail", 3465, "tls"),
             ca=ca, allowPrivate=True, domains=["example.test"]),
        dict(id="relay", name="Fixture relay", imap=endpoint("mail", 3993, "tls"), smtp=endpoint("relay", 3465, "tls"),
             ca=ca, allowPrivate=True),
        dict(id="counted", name="Fixture relay for both", imap=endpoint("relay", 3993, "tls"), smtp=endpoint("relay", 3465, "tls"),
             ca=ca, allowPrivate=True),
        *[dict(id=name, name=f"Fixture {name}", imap=endpoint("mail", 3993, "tls"), smtp=endpoint(name, 3465, "tls"), ca=ca, allowPrivate=True)
          for name in ("relay2", "relay3")],
        dict(id="plaintext", name="Plaintext only", imap=endpoint("mail", 3143, "starttls"), smtp=endpoint("mail", 3025, "starttls"),
             ca=ca, allowPrivate=True),
        dict(id="imposter", name="Wrong certificate name", imap=endpoint("imposter", 3993, "tls"), smtp=endpoint("imposter", 3465, "tls"),
             ca=ca, allowPrivate=True),
        dict(id="dovecot", name="Dovecot", imap=endpoint("dovecot", 31993, "tls"), smtp=endpoint("mail", 3465, "tls"),
             ca=ca, allowPrivate=True),
        dict(id="untrusted", name="Untrusted certificate", imap=endpoint("mail", 3993, "tls"), smtp=endpoint("mail", 3465, "tls"),
             allowPrivate=True),
    ]))

def group_admission(diagnosis=False):
    """The operator's admission of mail-team for Mail's route. Authorization reads the file for each check. Without
    settingsDiagnosis it answers only a member's question about their own groups."""
    entry = dict(organizationId="org-first", action=action, resource=resource("org-first"), groupIds=["mail-team"])
    write("group-admission.json", [dict(entry, settingsDiagnosis=True) if diagnosis else entry])

def encoded(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")

# The two Gateways. Identity names the one that asked for a delegation in it. Authorization answers a settings check
# for the server's and an organization's settings and for a diagnosis only on a delegation of the administrative Gateway
# (FP_SETTINGS_GATEWAY_ISSUER in tests/run.sh); a workspace delegation for the same member and route is refused there.
WORKSPACE_GATEWAY, ADMINISTRATIVE_GATEWAY = "fixture-gateway", "fixture-admin-gateway"

def gateway_of(path):
    """The Gateway through which a request for this path of Mail comes in an installation."""
    # The routes under /accounts/hosted are decided by the organization's settings permission (PRD 0093 E-11), which
    # counts only on a delegation of the administrative Gateway.
    administrative = any(path == level or path.startswith(level + "?") for level in ("/settings/server", "/settings/organization")) or path.startswith("/accounts/hosted")
    return ADMINISTRATIVE_GATEWAY if administrative or path.startswith("/settings/diagnosis/") else WORKSPACE_GATEWAY

def token(org, who, gateway=WORKSPACE_GATEWAY):
    now = int(time.time())
    header = encoded(b'{"alg":"EdDSA","typ":"JWT"}')
    # As a Gateway's route delegation: issued by Identity's delegation issuer for that Gateway, for one member and route.
    claims = encoded(json.dumps(dict(iss="fixture-issuer", delegated_by=gateway, aud="fp.authorization", sub=who, scope="authorization:check",
        iat=now, nbf=now, exp=now + 5, jti=str(uuid4()), organization_id=org, action=action,
        resource_owner="org.fuzzypeanut.mail", resource_type="platform.route", resource_id="mailbox", capability_version="1.0.0")).encode())
    payload = f"{header}.{claims}"
    from tempfile import NamedTemporaryFile
    with NamedTemporaryFile(dir=root) as message:
        message.write(payload.encode())
        message.flush()
        signed = run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", "issuer.pem", "-in", message.name)
    return payload + "." + encoded(signed)

def api(method, path, body=None, who=alice_actor, org="org-first", expected=200, headers=None, params=None, raw=False, gateway=None, repeat=0):  # noqa: PLR0913
    """One request. With repeat, for a read that a phase polls: asked again when its delegation was over on arrival."""
    assert not repeat or method == "GET", "only a read is asked again"
    tls = ssl.create_default_context(cafile=root / "ca.crt")
    tls.load_cert_chain(root / "tls.crt", root / "tls.key")
    target = base + path + ("?" + urlencode(params) if params else "")
    data = json.dumps(body).encode() if body is not None else None
    # Authorization takes a delegation for five seconds at most. It is signed last, when the body is ready, and one whose
    # signing took long is replaced before it is sent. A large body needs more of the five seconds to arrive.
    fresh = 1 if data and len(data) > 1024 * 1024 else 2
    for _ in range(10):
        asked = int(time.time())
        all_headers = {"Authorization": "Bearer " + token(org, who, gateway or gateway_of(path))}
        if time.time() < asked + fresh:
            break
    if body is not None:
        all_headers["Content-Type"] = "application/json"
    all_headers.update(headers or {})
    try:
        answer = urlopen(Request(target, method=method, headers=all_headers, data=data), context=tls, timeout=120)
    except HTTPError as error:
        answer = error
    with answer:
        text = answer.read()
        expected_set = set(expected) if isinstance(expected, (tuple, list, set)) else {expected}
        # On a busy machine the delegation can be over before Mail has asked Authorization. Mail's answer does not say whether
        # that was the reason, so nothing but a read that asked for it is repeated, and only after the refusal of access itself.
        if repeat and answer.status == 403 and 403 not in expected_set and time.time() >= asked + 5 and json.loads(text).get("code") == "ACCESS_DENIED":
            print(f"AGAIN {method} {path}: 403 {time.time() - asked:.1f} s after its delegation was issued, for five seconds at most", file=sys.stderr, flush=True)
            return api(method, path, body, who, org, expected, headers, params, raw, gateway, repeat - 1)
        assert answer.status in expected_set, (method, path, answer.status, expected, text[:400], f"{time.time() - asked:.1f} s after its delegation was issued")
        if raw:
            return text
        return json.loads(text) if text else None

def server_tls():
    return ssl.create_default_context(cafile=CA)

def imap_login(user):
    connection = imaplib.IMAP4_SSL("mail", 3993, ssl_context=server_tls())
    connection.login(f"{user}@example.test", PASSWORDS[user])
    return connection

def smtp_send(user, message):
    with smtplib.SMTP_SSL("mail", 3465, context=server_tls(), timeout=30) as smtp:
        smtp.login(f"{user}@example.test", PASSWORDS[user])
        smtp.send_message(message)

def answered(result):
    """The data of an imaplib answer. Without this, a refused command would look like an empty folder or a change that was made."""
    status, data = result
    assert status == "OK", (status, data)
    return data

def fetched_messages(connection, uids):
    """The messages with these UIDs that are still there. One that was expunged or moved between the search and its FETCH
    has no answer (imaplib gives [None], or Dovecot BODY[] NIL) and is left out: it is no longer in the folder. Neither GreenMail
    nor Dovecot refuses the FETCH for it, so a refusal is always a fault."""
    messages = []
    for uid in uids:
        fetched = answered(connection.uid("FETCH", uid, "(FLAGS BODY.PEEK[])"))
        # A flag change that the server reported during the SEARCH comes first, as bytes and not as a tuple: imaplib
        # keeps every untagged FETCH response until the next FETCH command.
        answer = next((part for part in fetched if isinstance(part, tuple)), None)
        if answer is None:
            continue
        flags, raw = answer[0].decode(), answer[1]
        messages.append((uid.decode(), flags, email.message_from_bytes(raw, policy=email.policy.default), raw))
    return messages

def server_messages(user, folder="INBOX", search="ALL"):
    connection = imap_login(user)
    try:
        status, _ = connection.select(f'"{folder}"')
        assert status == "OK", folder
        data = answered(connection.uid("SEARCH", None, search))
        return fetched_messages(connection, data[0].split())
    finally:
        try:
            connection.logout()
        except (imaplib.IMAP4.error, OSError):
            pass  # A failure inside the block is the one worth reporting.

def subjects_of(connection, search):
    """Subjects of the Inbox messages SEARCH finds, one per UID found, in one FETCH of their Subject headers. None if a
    command failed or the FETCH did not answer for every UID found, so an incomplete answer never counts."""
    if connection.select("INBOX")[0] != "OK":
        return None
    status, data = connection.uid("SEARCH", None, search)
    if status != "OK":
        return None
    uids = set(data[0].split())
    if not uids:
        return []
    status, fetched = connection.uid("FETCH", b",".join(sorted(uids)), "(UID BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
    if status != "OK":
        return None
    subjects = {}
    for part in fetched:
        if isinstance(part, tuple) and (uid := re.search(rb"\bUID (\d+)", part[0])):
            subjects[uid[1]] = email.message_from_bytes(part[1], policy=email.policy.default)["Subject"]
    return list(subjects.values()) if set(subjects) == uids else None

def server_subjects(user, search):
    """subjects_of for USER. None if the fixture dropped the connection, which a polling caller retries."""
    try:
        connection = imap_login(user)
    except (imaplib.IMAP4.abort, OSError):
        return None
    try:
        return subjects_of(connection, search)
    except (imaplib.IMAP4.abort, OSError):
        return None
    finally:
        try:
            connection.logout()
        except (imaplib.IMAP4.error, OSError):
            pass

def wait(predicate, what, seconds=90, interval=1.0):
    deadline = time.time() + seconds
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {what}: {last}")

def folder(account, role=None, name=None, who=alice_actor, org="org-first"):  # noqa: PLR0913
    folders = api("GET", "/folders", params={"account": account}, who=who, org=org)["items"]
    for item in folders:
        if (role and item["role"] == role) or (name and item["name"] == name):
            return item
    return None

def all_pages(params, who=alice_actor, org="org-first"):
    items, cursor = [], None
    while True:
        page = api("GET", "/messages", params={**params, **({"cursor": cursor} if cursor else {}), "limit": 100}, who=who, org=org)
        items += page["items"]
        cursor = page["nextCursor"]
        if not cursor:
            return items

def sync(account, who=alice_actor, org="org-first"):
    api("POST", "/accounts/sync", params={"id": account}, who=who, org=org)

def account_status(account, who=alice_actor, org="org-first"):
    return next(a for a in api("GET", "/accounts", who=who, org=org, repeat=5)["items"] if a["id"] == account)

def settled(account, who=alice_actor, allow_error=False, org="org-first"):
    """Request a sync and wait until it has finished."""
    sync(account, who, org)
    status = wait(lambda: (lambda a: a if not a["syncPending"] and a["status"] != "syncing" else None)(account_status(account, who, org)),
                  "a completed sync", 180)
    assert allow_error or status["status"] == "connected", status
    return status

def message(subject, sender="bob", to=("alice",), body="Hello", html=None, attachments=(), headers=None):
    m = EmailMessage()
    m["From"] = f"{sender.title()} Example <{sender}@example.test>"
    m["To"] = ", ".join(f"{u}@example.test" for u in to)
    m["Subject"] = subject
    m["Message-ID"] = f"<{uuid4()}@example.test>"
    for key, value in (headers or {}).items():
        m[key] = value
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    for name, kind, data in attachments:
        maintype, subtype = kind.split("/")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return m

ACCOUNT = dict(displayName="Alice Example", email="alice@example.test", provider="fixture", username="alice@example.test", password=PASSWORDS["alice"])

def seed_messages(bulk=120):
    inline_png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
    smtp_send("bob", message("Plain hello", body="Hello Alice, this is a plain message about pineapples."))
    rich = message("Rich newsletter", body="Plain alternative",
        html='<p onclick="steal()" style="color:#123456">Hi <b>Alice</b><script>alert(1)</script></p>'
             '<img src="https://tracker.invalid/open.gif" width="1"><img src="cid:logo@fixture"><a href="javascript:x()">x</a>')
    rich.get_payload()[1].add_related(inline_png, maintype="image", subtype="png", cid="<logo@fixture>")
    smtp_send("bob", rich)
    attachment = os.urandom(2_600_000)
    save_state(attachment_sha=hashlib.sha256(attachment).hexdigest())
    smtp_send("bob", message("Report attached", body="See the report.", attachments=[("report.bin", "application/octet-stream", attachment)]))
    malformed = (b"From: bob@example.test\r\nTo: alice@example.test\r\nSubject: Malformed\r\nMessage-ID: <malformed@example.test>\r\n"
                 b"Content-Type: multipart/mixed; boundary=\"zzz\"\r\n\r\n--zzz\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n"
                 b"!!!not base64\xff\xfe\r\n--zzz\r\nContent-Type: multipart/alternative; boundary=\"\r\n\r\n" + b"\x00\x01" * 200)
    with smtplib.SMTP_SSL("mail", 3465, context=server_tls()) as smtp:
        smtp.login("bob@example.test", PASSWORDS["bob"])
        smtp.sendmail("bob@example.test", ["alice@example.test"], malformed)
    invitation = message("Invitation: Planning", body="You are invited")
    ics = ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:plan-1@example.test\r\nSUMMARY:Planning\r\n"
           "DTSTART:20261215T100000Z\r\nDTEND:20261215T110000Z\r\nORGANIZER;CN=Bob:mailto:bob@example.test\r\n"
           "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
    invitation.add_alternative(ics, subtype="calendar", params={"method": "REQUEST"})
    smtp_send("bob", invitation)
    with smtplib.SMTP_SSL("mail", 3465, context=server_tls()) as smtp:
        smtp.login("bob@example.test", PASSWORDS["bob"])
        for index in range(bulk):
            dated = email.utils.format_datetime(email.utils.localtime() - __import__("datetime").timedelta(hours=2, minutes=index))
            smtp.send_message(message(f"Bulk {index:03d}", body=f"Bulk body {index}", headers={"Date": dated}))

def server_ready():
    try:
        imap_login("bob").logout()
        with smtplib.SMTP_SSL("mail", 3465, context=server_tls(), timeout=5) as smtp:
            smtp.login("bob@example.test", PASSWORDS["bob"])
        return True
    except (OSError, imaplib.IMAP4.error, smtplib.SMTPException):
        return False

def setup():
    for _ in range(60):
        try:
            providers = api("GET", "/providers")
            break
        except (URLError, ConnectionError, AssertionError, OSError):
            time.sleep(1)
    else:
        raise AssertionError("Mail did not become ready")
    assert any(p["id"] == "fixture" for p in providers["providers"]) and providers["allowCustom"]
    wait(server_ready, "the fixture mail server", 120)
    custom = dict(ACCOUNT, provider="custom", imap=dict(host="mail", port=3993, security="tls"), smtp=dict(host="mail", port=3465, security="tls"))
    denied = api("POST", "/accounts/test", custom)
    assert not denied["passed"] and {s["code"] for s in denied["steps"]} == {"DESTINATION_NOT_APPROVED"}, denied
    assert api("POST", "/accounts", custom, expected=422)["steps"][0]["code"] == "DESTINATION_NOT_APPROVED"
    print("PASS private destinations are denied for user-entered hosts before any credential is sent")
    for provider, code in (*([("plaintext", "TLS_FAILED")] if greenmail_only("server-without-starttls") else []), ("imposter", "TLS_FAILED"), ("untrusted", "TLS_FAILED")):
        result = api("POST", "/accounts/test", dict(ACCOUNT, provider=provider))
        assert not result["passed"] and {s["code"] for s in result["steps"]} == {code}, (provider, result)
    print(f"PASS {'missing STARTTLS, ' if PROVIDER == 'greenmail' else ''}certificate name mismatch and untrusted certificates fail without downgrade")
    wrong = api("POST", "/accounts/test", dict(ACCOUNT, password="wrong"))
    assert not wrong["passed"] and wrong["steps"][0]["code"] == "AUTHENTICATION_FAILED", wrong
    assert api("POST", "/accounts", dict(ACCOUNT, password="wrong"), expected=422)["code"] == "CONNECTION_TEST_FAILED"
    assert api("GET", "/accounts")["items"] == []
    assert api("POST", "/accounts/test", ACCOUNT)["passed"]
    print("PASS guided connection test reports the failing step and nothing is saved on failure")
    created = api("POST", "/accounts", ACCOUNT, expected=201)
    assert "password" not in json.dumps(created) and PASSWORDS["alice"] not in json.dumps(created) and created["hasCredential"]
    api("POST", "/accounts", ACCOUNT, expected=409)
    account = created["id"]
    save_state(account=account)
    missing = greenmail_only("creates-standard-folders")
    for name in ("Sent", "Drafts", "Archive", "Trash"):
        if missing or name == "Archive":
            api("POST", "/folders", dict(account=account, name=name))
        else:
            assert api("POST", "/folders", dict(account=account, name=name), expected=409)["code"] == "FOLDER_NOT_CREATED", name
    print("PASS account created with sealed credentials and the standard folders the server did not have created there")
    seed_messages()
    settled(account)
    inbox = folder(account, role="inbox")
    wait(lambda: len(all_pages({"folder": inbox["id"]})) >= 125 or settled(account) and False, "125 inbox messages", 120)
    roles = {f["role"] for f in api("GET", "/folders", params={"account": account})["items"]}
    assert {"inbox", "sent", "drafts", "archive", "trash"} <= roles, roles
    print("PASS initial synchronization identified standard folders and cached the Inbox")

def find(account, subject, role="inbox", who=alice_actor, org="org-first"):
    target = folder(account, role=role, who=who, org=org)
    for item in all_pages({"folder": target["id"]}, who=who, org=org):
        if item["subject"] == subject:
            return item
    return None

def chunks(path_params):
    data, offset = b"", 0
    while True:
        part = api("GET", "/attachment", params={**path_params, "offset": offset})
        data += base64.b64decode(part["data"])
        offset = part["offset"] + len(base64.b64decode(part["data"]))
        if part["done"]:
            return part, data

def upload(draft, name, payload):
    begin = api("POST", "/draft/attachments", dict(name=name, contentType="application/octet-stream", size=len(payload)), params={"draft": draft})
    step = 2 * 1024 * 1024
    for offset in range(0, len(payload), step):
        chunk = payload[offset:offset + step]
        for _ in range(2):  # Re-sending a received chunk is acknowledged without duplication.
            api("PUT", "/draft/attachment", dict(data=base64.b64encode(chunk).decode()), params={"id": begin["id"], "offset": offset})
    return begin["id"]

PICTURE = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")

def add_picture(draft, name="chart.png", payload=PICTURE):
    """A picture for the text of a draft (PRD 0101)."""
    begin = api("POST", "/draft/attachments", dict(name=name, contentType="image/png", size=len(payload), inline=True), params={"draft": draft})
    for offset in range(0, len(payload), 2 * 1024 * 1024):
        api("PUT", "/draft/attachment", dict(data=base64.b64encode(payload[offset:offset + 2 * 1024 * 1024]).decode()), params={"id": begin["id"], "offset": offset})
    return begin

def draft_pictures(account, rich, plain):
    """PRD 0101: pictures in the text of a draft. rich shows an inline picture and one from the web."""
    save = lambda draft, html, **fields: api("PUT", "/draft", dict(html=html, **fields), params={"id": draft}, headers={"If-Match": f'"{latest_revision(draft)}"'})
    read = lambda draft: api("GET", "/draft", params={"id": draft})
    send = lambda draft: wait_submission(api("POST", "/send", dict(draft=draft, revision=latest_revision(draft)), expected=202)["id"], {"relayed"})
    received = lambda subject: wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == subject], subject)[0][2]
    to_bob = dict(to=[dict(address="bob@example.test")])
    draft = api("POST", "/drafts", dict(account=account, fields=dict(html='<p>New<img src="https://remote.example/a.png" alt="Web"></p>')), expected=201)
    assert draft["html"] == "<p>New [Picture: Web] </p>", draft["html"]
    for wrong in (dict(contentType="image/svg+xml"), dict(contentType="text/html"), dict(size=0), dict(inline="yes"), dict(contentId="mine@example.test")):
        api("POST", "/draft/attachments", {**dict(name="a.png", contentType="image/png", size=5, inline=True), **wrong}, params={"draft": draft["id"]}, expected=400)
    api("POST", "/draft/attachments", dict(name="a.png", contentType="image/png", size=20 * 1024 * 1024 + 1, inline=True), params={"draft": draft["id"]}, expected=413)
    large = PICTURE + os.urandom(2_500_000)
    one, two, unused = add_picture(draft["id"]), add_picture(draft["id"], "large.png", large), add_picture(draft["id"], "unused.png")
    other = api("POST", "/drafts", dict(account=account), expected=201)
    foreign = add_picture(other["id"])
    assert one["contentId"] == one["id"].replace("-", "") + "@example.test"
    assert [a["contentId"] for a in read(draft["id"])["attachments"]] == [p["contentId"] for p in (one, two, unused)]
    # The owner of the draft reads it in parts, and nobody else.
    data, offset, parts = b"", 0, 0
    while True:
        part = api("GET", "/draft/attachment", params={"id": two["id"], "offset": offset})
        data, parts = data + base64.b64decode(part["data"]), parts + 1
        offset = len(data)
        if part["done"]: break
    assert data == large and parts == 2 and (part["name"], part["contentType"], part["size"]) == ("large.png", "image/png", len(large))
    for who, org in ((other_actor, "org-first"), (alice_actor, "org-second")):
        api("GET", "/draft/attachment", params={"id": two["id"], "offset": 0}, who=who, org=org, expected=404)
    api("GET", "/draft/attachment", params={"id": str(uuid4()), "offset": 0}, expected=404)
    for offset in (-1, len(large) + 1):
        api("GET", "/draft/attachment", params={"id": two["id"], "offset": offset}, expected=400)
    begun = api("POST", "/draft/attachments", dict(name="a.png", contentType="image/png", size=5, inline=True), params={"draft": draft["id"]})
    assert api("GET", "/draft/attachment", params={"id": begun["id"], "offset": 0}, expected=409)["code"] == "ATTACHMENT_UPLOADING"
    api("DELETE", "/draft/attachment", params={"id": begun["id"]})
    # Only pictures of this draft stay in its text.
    image = lambda picture, alt: f'<img alt="{alt}" src="cid:{picture["contentId"]}">'
    html = f'<p>{image(one, "Sales &amp; costs")} and {image(two, "Large")}{image(foreign, "Foreign")}<img src="https://remote.example/a.png"><img src="data:image/png;base64,AAAA" alt="Data"></p>'
    save(draft["id"], html, subject="Pictures", **to_bob)
    stored = read(draft["id"])["html"]
    assert stored == f'<p>{image(one, "Sales &amp; costs")} and {image(two, "Large")} [Picture: Foreign]  [Picture: Data] </p>', stored
    # A picture that is removed after the text was saved leaves no broken image. One that the text does not show is an attachment.
    third = add_picture(draft["id"], "third.png")
    save(draft["id"], stored.replace("</p>", image(third, "Third") + "</p>"), subject="Pictures", **to_bob)
    api("DELETE", "/draft/attachment", params={"id": third["id"]})
    # An upload that is not finished holds the message back, also if the text does not show the picture.
    begun = api("POST", "/draft/attachments", dict(name="a.png", contentType="image/png", size=5, inline=True), params={"draft": draft["id"]})
    assert api("POST", "/send", dict(draft=draft["id"], revision=latest_revision(draft["id"])), expected=409)["code"] == "ATTACHMENT_UPLOADING"
    api("DELETE", "/draft/attachment", params={"id": begun["id"]})
    # Sending is undone and done again: the draft has its pictures as before.
    before = read(draft["id"])
    later = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))
    undone = api("POST", "/send", dict(draft=draft["id"], revision=before["revision"], sendAt=later), expected=202)
    api("POST", "/submission/cancel", params={"id": undone["id"]})
    after = read(draft["id"])
    assert after["state"] == "editing" and (after["html"], after["attachments"]) == (before["html"], before["attachments"]), after
    assert base64.b64decode(api("GET", "/draft/attachment", params={"id": one["id"], "offset": 0})["data"]) == PICTURE
    send(draft["id"])
    message = received("Pictures")
    page, plain_text = (message.get_body(preferencelist=(kind,)).get_content() for kind in ("html", "plain"))
    assert page.count("<img") == 2 and "remote.example" not in page and third["contentId"] not in page and "[Picture: Third]" in page, page
    assert "[Picture: Sales & costs] and [Picture: Large]" in plain_text, plain_text
    related = [p for p in message.walk() if p.get_content_type() == "multipart/related"]
    assert len(related) == 1 and [p.get_content_type() for p in related[0].iter_parts()] == ["text/html", "image/png", "image/png"]
    shown = list(related[0].iter_parts())[1:]
    assert [(p["Content-ID"].strip("<>"), p.get_filename(), p.get_content_disposition()) for p in shown] == [(one["contentId"], "chart.png", "inline"), (two["contentId"], "large.png", "inline")]
    assert shown[1].get_payload(decode=True) == large
    assert [(p.get_filename(), p.get_content_disposition()) for p in message.walk() if p.get_filename() == "unused.png"] == [("unused.png", "attachment")]
    api("DELETE", "/draft", params={"id": other["id"]}, headers={"If-Match": f'"{latest_revision(other["id"])}"'})
    # A forwarded message keeps its pictures in their places, a reply has their alternative text.
    forward = api("POST", "/drafts", dict(account=account, mode="forward", source=rich["id"]), expected=201)
    kept = [a for a in forward["attachments"] if a["contentId"]]
    assert len(kept) == 1 and forward["html"].count("<img") == 1 and f'src="cid:{kept[0]["contentId"]}"' in forward["html"], forward
    save(forward["id"], forward["html"], subject="Fwd: pictures", **to_bob)
    send(forward["id"])
    parts = [p for p in received("Fwd: pictures").walk() if p["Content-ID"]]
    assert len(parts) == 1 and parts[0]["Content-ID"].strip("<>") == kept[0]["contentId"] and parts[0].get_payload(decode=True).startswith(b"\x89PNG")
    # A composer that does not know pictures drops them from the text and lists them as attachments: they arrive as such.
    forward = api("POST", "/drafts", dict(account=account, mode="forward", source=rich["id"]), expected=201)
    save(forward["id"], "<p>Older composer</p>", subject="Fwd: older", **to_bob)
    send(forward["id"])
    assert len([p for p in received("Fwd: older").iter_attachments() if p.get_content_type() == "image/png"]) == 1
    reply = api("POST", "/drafts", dict(account=account, mode="reply", source=rich["id"]), expected=201)
    assert "<img" not in reply["html"] and not reply["attachments"], reply
    api("DELETE", "/draft", params={"id": reply["id"]}, headers={"If-Match": f'"{reply["revision"]}"'})
    print("PASS pictures in the text of a draft: only its own, read by its owner alone, sent with the text, named in plain text, kept in a forward")

def latest_revision(draft):
    return api("GET", "/draft", params={"id": draft})["revision"]

def wait_submission(submission, statuses, seconds=120):
    return wait(lambda: next((s for s in api("GET", "/submissions", repeat=5)["items"] if s["id"] == submission and s["status"] in statuses), None),
                f"submission {statuses}", seconds)

def conversation_copies(account, note):
    """Which messages of a conversation are copies of one message. note: the IDs of a note to self in Inbox and in Sent."""
    def incoming(subject, body, message_id, date, references):
        smtp_raw = message(subject, body=body, headers={"Date": date, "References": references})
        smtp_raw.replace_header("Message-ID", message_id)
        smtp_send("bob", smtp_raw)
    def in_folder(subject, role, count):
        target = folder(account, role=role)["id"]
        found = wait(lambda: (lambda items: items if len(items) == count else None)(
            [i for i in all_pages({"folder": target}) if i["subject"] == subject]), f"{count} of {subject} in {role}", 120)
        for item in found:
            api("GET", "/message", params={"id": item["id"]})
        return [i["id"] for i in found]
    def conversation(opened):
        return api("GET", "/thread", params={"id": opened})["items"]
    now = email.utils.format_datetime(email.utils.localtime())
    # Two notifications of the same second, from one sender with one subject, are two messages.
    root = f"<{uuid4()}@example.test>"
    for number in (1, 2):
        incoming("Build finished", f"Build {number} is ready", f"<{uuid4()}@example.test>", now, root)
    builds = in_folder("Build finished", "inbox", 2)
    for opened in builds:
        assert sorted(i["id"] for i in conversation(opened)) == sorted(builds), "a notification of the same second is hidden"
    print("PASS a conversation shows two notifications of the same second from one sender with one subject")
    # A forged message copies everything a sender can choose, with the Message-ID, and is in another folder.
    chosen, root = f"<{uuid4()}@example.test>", f"<{uuid4()}@example.test>"
    incoming("Bank details", "Pay to account 1", chosen, now, root)
    first = in_folder("Bank details", "inbox", 1)
    api("POST", "/messages/move", dict(ids=first, role="archive"))
    settled(account)
    first = in_folder("Bank details", "archive", 1)
    incoming("Bank details", "Pay to account 2", chosen, now, root)
    second = in_folder("Bank details", "inbox", 1)
    for opened in first + second:
        shown = conversation(opened)
        assert sorted(i["id"] for i in shown) == sorted(first + second), "a message hides another one with other content"
        assert not any(i["copies"] for i in shown), shown
    # It is no copy, so it can join the first one in Archive.
    assert api("POST", "/messages/move", dict(ids=second, role="archive")) == {"moved": second, "present": []}
    settled(account)
    in_folder("Bank details", "archive", 2)
    # A message that has a copy in the destination stays where it is. Another copy, in Sent, does not matter.
    subject = "In three folders"
    incoming(subject, "One message", f"<{uuid4()}@example.test>", now, f"<{uuid4()}@example.test>")
    here = in_folder(subject, "inbox", 1)
    raw = [m for m in server_messages("alice") if m[2]["Subject"] == subject][0][3]
    def appended(box):
        connection = imap_login("alice")
        assert connection.append(box, None, None, raw)[0] == "OK"
        connection.logout()
        settled(account)
    at_server = lambda box: len([m for m in server_messages("alice", box) if m[2]["Subject"] == subject])
    appended("Sent")
    sent = in_folder(subject, "sent", 1)
    boxes = {role: folder(account, role=role)["id"] for role in ("inbox", "archive", "sent", "trash")}
    assert api("POST", "/messages/move", dict(ids=here, folder=boxes["sent"])) == {"moved": [], "present": here}
    assert api("POST", "/messages/move", dict(ids=sent, role="inbox")) == {"moved": [], "present": sent}
    assert (at_server("INBOX"), at_server("Sent")) == (1, 1)
    assert api("POST", "/messages/move", dict(ids=here, role="archive")) == {"moved": here, "present": []}
    settled(account)
    archived = in_folder(subject, "archive", 1)
    assert (at_server("INBOX"), at_server("Archive"), at_server("Sent")) == (0, 1, 1)
    appended("INBOX")
    here = in_folder(subject, "inbox", 1)
    [kept] = conversation(here[0])
    assert kept["id"] == here[0] and {(c["id"], c["folderRole"]) for c in kept["copies"]} == {(archived[0], "archive"), (sent[0], "sent")}, kept
    for target in (dict(role="archive"), dict(folder=boxes["archive"])):
        assert api("POST", "/messages/move", dict(ids=here, **target)) == {"moved": [], "present": here}
    assert (at_server("INBOX"), at_server("Archive"), at_server("Sent")) == (1, 1, 1)
    # The copy in Archive is gone from the server, and Mail does not know it yet. The refused move makes it look at once, not at the
    # next regular time, a minute after the last one.
    settled(account)
    connection = imap_login("alice")
    answered(connection.select("Archive"))
    for uid in answered(connection.uid("SEARCH", "SUBJECT", f'"{subject}"'))[0].split():
        answered(connection.uid("STORE", uid, "+FLAGS", "(\\Deleted)"))
    answered(connection.expunge())
    connection.logout()
    assert api("POST", "/messages/move", dict(ids=here, role="archive")) == {"moved": [], "present": here}
    wait(lambda: not [i for i in all_pages({"folder": boxes["archive"]}) if i["subject"] == subject], "the synchronization after a refused move", 30)
    assert api("POST", "/messages/move", dict(ids=here, role="archive")) == {"moved": here, "present": []}
    settled(account)
    archived = in_folder(subject, "archive", 1)
    appended("INBOX")
    here = in_folder(subject, "inbox", 1)
    # To Trash go all of them, also one after the other.
    for copy in (here, archived, sent):
        assert api("POST", "/messages/move", dict(ids=copy, role="trash")) == {"moved": copy, "present": []}
        settled(account)
    assert (at_server("INBOX"), at_server("Archive"), at_server("Sent"), at_server("Trash")) == (0, 0, 0, 3)
    print("PASS a message with a copy in the destination was not moved there a second time, from Inbox to Archive and to Sent and back; to Trash went every copy")
    # The conversation is limited to 200 messages. The opened one is always among them, also as the last of 201.
    connection = imap_login("alice")
    answered(connection.create("Long conversation"))
    root, start = f"<{uuid4()}@example.test>", time.time() - 86400
    for n in range(201):
        entry = message(f"Long {n:03d}", headers={"Date": email.utils.formatdate(start + n), "References": root})
        assert connection.append("Long conversation", None, None, entry.as_bytes())[0] == "OK"
    connection.logout()
    settled(account)
    box = folder(account, name="Long conversation")["id"]
    entries = wait(lambda: (lambda found: found if len(found) == 201 else None)({i["subject"]: i["id"] for i in all_pages({"folder": box})}), "the long conversation", 120)
    for last, others in (("Long 200", range(199)), ("Long 000", range(1, 200))):
        assert sorted(i["subject"] for i in conversation(entries[last])) == sorted([last] + [f"Long {n:03d}" for n in others]), last
    print("PASS a conversation of 201 messages shows 200 of them, and the opened one is among them, first or last")
    print("PASS a message with the same Message-ID, sender, date and subject but other content does not hide the first one")
    # The note was not opened, but an answer to it: the received copy is shown, and an action reaches both.
    note_id = [m for m in server_messages("alice") if m[2]["Subject"] == "Note to self"][0][2]["Message-ID"]
    incoming("Re: Note to self", "I remember", f"<{uuid4()}@example.test>", now, note_id)
    answer = in_folder("Re: Note to self", "inbox", 1)[0]
    shown = conversation(answer)
    assert {i["id"] for i in shown} == {answer, note["inbox"]}, shown
    kept = next(i for i in shown if i["id"] == note["inbox"])
    assert [(c["id"], c["folderRole"]) for c in kept["copies"]] == [(note["sent"], "sent")], kept
    api("POST", "/messages/flags", dict(ids=[note["inbox"]], seen=True))
    api("POST", "/messages/flags", dict(ids=[note["sent"]], seen=False))
    assert next(i for i in conversation(answer) if i["id"] == note["inbox"])["seen"] is False, "an unread copy is not reported"
    every = [kept["id"]] + [c["id"] for c in kept["copies"]]
    assert sorted(api("POST", "/messages/move", dict(ids=every, role="trash"))["moved"]) == sorted(every)
    for box in ("INBOX", "Sent"):
        assert not [m for m in server_messages("alice", box) if m[2]["Subject"] == "Note to self"], f"a copy of the note stays in {box}"
    assert [i["id"] for i in conversation(answer)] == [answer]
    print("PASS a conversation prefers the received copy and names the one in Sent, so that moving to Trash takes both")

def increment1():
    state = load_state()
    account = state["account"]
    inbox = folder(account, role="inbox")
    first = api("GET", "/messages", params={"folder": inbox["id"], "limit": 50})
    second = api("GET", "/messages", params={"folder": inbox["id"], "limit": 50, "cursor": first["nextCursor"]})
    assert len(first["items"]) == 50 and first["nextCursor"] and len(second["items"]) == 50
    assert not {i["id"] for i in first["items"]} & {i["id"] for i in second["items"]}
    dates = [i["sentAt"] for i in first["items"] + second["items"]]
    assert dates == sorted(dates, reverse=True)
    assert all(not i["seen"] for i in first["items"])
    api("GET", "/messages", params={"folder": inbox["id"], "cursor": "garbage"}, expected=400)
    print("PASS stable server-side cursor pagination with unread state")
    unified = api("GET", "/messages", params={"view": "inbox", "limit": 10})
    assert len(unified["items"]) == 10
    plain = find(account, "Plain hello")
    assert plain and plain["from"]["address"] == "bob@example.test"
    wait(lambda: any(i["id"] == plain["id"] for i in api("GET", "/messages", params={"view": "all", "q": "pineapples"})["items"]), "body search", 120)
    print("PASS full-text search finds message body text")
    rich = api("GET", "/message", params={"id": find(account, "Rich newsletter")["id"]})
    html = rich["body"]["html"]
    for bad in ("<script", "onclick", "javascript:", "tracker.invalid", " src="):
        assert bad not in html, (bad, html)
    assert rich["body"]["remoteBlocked"] == 1 and 'data-fp-style="color:#123456"' in html
    inline = next(i for i in rich["body"]["images"] if i["source"] == "inline")
    part, data = chunks({"message": rich["id"], "index": inline["attachment"]})
    assert data.startswith(b"\x89PNG") and part["contentType"] == "image/png"
    remote = next(i for i in rich["body"]["images"] if i["source"] == "remote")
    api("GET", "/remote-image", params={"message": rich["id"], "index": remote["index"]}, expected=405)
    refused = api("POST", "/remote-image", dict(message=rich["id"], index=remote["index"]), expected=502)
    assert refused["code"] == "IMAGE_UNAVAILABLE"
    api("POST", "/remote-image", dict(message=rich["id"], index=inline["index"]), expected=400)
    print("PASS HTML sanitized, external content blocked by default and inline images served by authorized request")
    print("PASS remote images only by explicit POST consent; an unresolvable tracker host is refused")
    report = api("GET", "/message", params={"id": find(account, "Report attached")["id"]})
    assert report["hasAttachments"] and report["body"]["attachments"][0]["name"] == "report.bin"
    part, data = chunks({"message": report["id"], "index": 0})
    assert hashlib.sha256(data).hexdigest() == state["attachment_sha"] and part["size"] == 2_600_000
    print("PASS 2.6 MB attachment downloaded in bounded chunks with identical content")
    malformed = find(account, "Malformed")
    api("GET", "/message", params={"id": malformed["id"]}, expected=(200, 422))
    print("PASS malformed MIME handled without service failure")
    api("POST", "/messages/flags", dict(ids=[plain["id"]], seen=True, flagged=True))
    flags = [f for _, f, m, _ in server_messages("alice") if m["Subject"] == "Plain hello"][0]
    assert "\\Seen" in flags and "\\Flagged" in flags, flags
    print("PASS read and starred states round-trip to the server")
    # Compose, autosave, conflicts, attachments and idempotent send.
    draft = api("POST", "/drafts", dict(account=account), expected=201)
    fields = dict(to=[dict(name="Bob Example", address="bob@example.test")], cc=[dict(address="carol@example.test")],
                  bcc=[dict(address="dave@example.test")], subject="Quarterly plan", html="<p>Hi <b>Bob</b></p><script>bad()</script>")
    saved = api("PUT", "/draft", fields, params={"id": draft["id"]}, headers={"If-Match": '"1"'})
    assert saved["revision"] == 2
    stale = api("PUT", "/draft", dict(fields, subject="Stale"), params={"id": draft["id"]}, headers={"If-Match": '"1"'}, expected=412)
    assert stale["revision"] == 2
    bad = dict(fields, subject="Injected\r\nBcc: eve@example.test")
    api("PUT", "/draft", bad, params={"id": draft["id"]}, headers={"If-Match": '"2"'}, expected=400)
    api("PUT", "/draft", dict(fields, to=[dict(address="bob@example.test\r\nX: y")]), params={"id": draft["id"]}, headers={"If-Match": '"2"'}, expected=400)
    stored = api("GET", "/draft", params={"id": draft["id"]})
    assert "<script" not in stored["html"] and stored["subject"] == "Quarterly plan"
    print("PASS drafts autosave with revisions, stale revisions are rejected and header injection is refused")
    payload = os.urandom(3 * 1024 * 1024 + 17)
    upload(draft["id"], "plan.bin", payload)
    revision = latest_revision(draft["id"])
    first_send = api("POST", "/send", dict(draft=draft["id"], revision=revision), expected=202)
    repeat = api("POST", "/send", dict(draft=draft["id"], revision=revision), expected=200)
    assert repeat["id"] == first_send["id"]
    done = wait_submission(first_send["id"], {"relayed"})
    wait(lambda: next(s for s in api("GET", "/submissions")["items"] if s["id"] == first_send["id"])["sentCopy"] == "reconciled", "Sent reconciliation", 120)
    print("PASS repeated send requests created one submission that was relayed and reconciled in Sent")
    received = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == "Quarterly plan"], "delivery to bob")
    assert len(received) == 1
    _, _, delivered, raw = received[0]
    assert delivered["Bcc"] is None and b"dave@example.test" not in raw
    files = [p for p in delivered.iter_attachments()]
    assert files and hashlib.sha256(files[0].get_payload(decode=True)).hexdigest() == hashlib.sha256(payload).hexdigest()
    for user in ("carol", "dave"):
        copies = wait(lambda: [m for m in server_messages(user) if m[2]["Subject"] == "Quarterly plan"], f"delivery to {user}")
        assert copies[0][2]["Bcc"] is None and b"dave@example.test" not in copies[0][3]
    sent = [m for m in server_messages("alice", "Sent") if m[2]["Subject"] == "Quarterly plan"]
    assert len(sent) == 1 and "dave@example.test" in str(sent[0][2]["Bcc"])
    print("PASS actual delivery to To, Cc and Bcc recipients with Bcc absent from every delivered copy and kept in Sent")
    reply = api("POST", "/drafts", dict(account=account, mode="reply", source=plain["id"]), expected=201)
    assert reply["subject"] == "Re: Plain hello" and reply["to"][0]["address"] == "bob@example.test" and reply["inReplyTo"]
    sent_reply = api("POST", "/send", dict(draft=reply["id"], revision=reply["revision"]), expected=202)
    wait_submission(sent_reply["id"], {"relayed"})
    got = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == "Re: Plain hello"], "reply delivery")
    original_id = [m for m in server_messages("alice") if m[2]["Subject"] == "Plain hello"][0][2]["Message-ID"]
    assert got[0][2]["In-Reply-To"] == original_id and original_id in got[0][2]["References"]
    all_reply = api("POST", "/drafts", dict(account=account, mode="reply-all", source=find(account, "Quarterly plan", "sent")["id"]
                    if find(account, "Quarterly plan", "sent") else plain["id"]), expected=201)
    assert all(a["address"] != "alice@example.test" for a in all_reply["to"] + all_reply["cc"])
    api("DELETE", "/draft", params={"id": all_reply["id"]}, headers={"If-Match": f'"{all_reply["revision"]}"'})
    forward = api("POST", "/drafts", dict(account=account, mode="forward", source=report["id"]), expected=201)
    assert forward["subject"] == "Fwd: Report attached" and len(forward["attachments"]) == 1
    saved = api("PUT", "/draft", dict(to=[dict(address="carol@example.test")], subject=forward["subject"], html=forward["html"]),
                params={"id": forward["id"]}, headers={"If-Match": f'"{forward["revision"]}"'})
    sent_forward = api("POST", "/send", dict(draft=forward["id"], revision=saved["revision"]), expected=202)
    wait_submission(sent_forward["id"], {"relayed"})
    carol = wait(lambda: [m for m in server_messages("carol") if m[2]["Subject"] == "Fwd: Report attached"], "forward delivery")
    forwarded = [p for p in carol[0][2].iter_attachments()]
    assert hashlib.sha256(forwarded[0].get_payload(decode=True)).hexdigest() == state["attachment_sha"]
    print("PASS reply threading headers, reply-all recipient rules and forward with original attachments")
    draft_pictures(account, rich, plain)
    # A message to oneself is in Inbox and in Sent. The conversation shows it once, as the copy that was opened.
    own = api("POST", "/drafts", dict(account=account), expected=201)
    saved = api("PUT", "/draft", dict(to=[dict(address="alice@example.test")], subject="Note to self", html="<p>Remember</p>"),
                params={"id": own["id"]}, headers={"If-Match": f'"{own["revision"]}"'})
    wait_submission(api("POST", "/send", dict(draft=own["id"], revision=saved["revision"]), expected=202)["id"], {"relayed"})
    # Both copies come first, with their content: a check of the only copy there is would pass without merging anything.
    copies = {role: wait(lambda: find(account, "Note to self", role), f"the note in {role}", 120)["id"] for role in ("inbox", "sent")}
    for opened in copies.values():
        api("GET", "/message", params={"id": opened})
    for role, opened in copies.items():
        shown = api("GET", "/thread", params={"id": opened})["items"]
        assert [i["id"] for i in shown] == [opened], (role, opened, shown)
        assert [c["id"] for c in shown[0]["copies"]] == [i for i in copies.values() if i != opened], shown
    print("PASS a conversation shows a message that is in two folders once, as the copy that was opened")
    conversation_copies(account, copies)
    invite = api("GET", "/message", params={"id": find(account, "Invitation: Planning")["id"]})
    assert invite["body"]["invitation"]["summary"] == "Planning" and invite["body"]["invitation"]["organizer"] == "bob@example.test"
    answer = api("POST", "/invitation/respond", dict(message=invite["id"], response="accept"), expected=202)
    wait_submission(answer["submission"], {"relayed"})
    accepted = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == "Accepted: Planning"], "invitation reply")
    assert b"METHOD:REPLY" in accepted[0][3] and b"PARTSTAT=ACCEPTED:mailto:alice@example.test" in accepted[0][3]
    print("PASS meeting invitation summarized and answered with an iTIP REPLY over real SMTP")
    scheduled = api("POST", "/drafts", dict(account=account, fields=dict(to=[dict(address="bob@example.test")], subject="Later", html="<p>later</p>")), expected=201)
    queued = api("POST", "/send", dict(draft=scheduled["id"], revision=scheduled["revision"], sendAt=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))), expected=202)
    assert queued["status"] == "scheduled"
    cancelled = api("POST", "/submission/cancel", params={"id": queued["id"]})
    assert cancelled["draftId"] == scheduled["id"] and api("GET", "/draft", params={"id": scheduled["id"]})["state"] == "editing"
    print("PASS scheduled sending with explicit cancellation returning the draft to editing")
    archive = folder(account, role="archive")
    api("POST", "/messages/move", dict(ids=[plain["id"]], role="archive"))
    wait(lambda: any(m[2]["Subject"] == "Plain hello" for m in server_messages("alice", "Archive")), "archive on server")
    settled(account)
    archived = find(account, "Plain hello", "archive")
    assert archived and archived["folderId"] == archive["id"]
    bulk = [find(account, f"Bulk {i:03d}")["id"] for i in (0, 1, 2)]
    api("POST", "/messages/move", dict(ids=bulk, role="trash"))
    settled(account)
    trashed = [i["id"] for i in all_pages({"folder": folder(account, role="trash")["id"]}) if i["subject"].startswith("Bulk 00")]
    assert len(trashed) == 3
    api("POST", "/messages/delete", dict(ids=trashed))
    assert not [m for m in server_messages("alice", "Trash") if m[2]["Subject"].startswith("Bulk 00")]
    print("PASS move, archive, trash and permanent delete round-trip to the server")
    created = api("POST", "/folders", dict(account=account, name="Projects"))
    api("PUT", "/folders", dict(name="Projects 2026"), params={"id": created["id"]})
    settled(account)
    renamed = folder(account, name="Projects 2026")
    assert renamed and not folder(account, name="Projects")
    # GreenMail 2.1.8 fails DELETE of any mailbox that was previously selected (server NullPointerException),
    # so deletion is verified on a folder that has not been synchronized yet.
    temporary = api("POST", "/folders", dict(account=account, name="Temporary"))
    api("DELETE", "/folders", params={"id": temporary["id"]})
    assert not [m for m in answered(imap_login("alice").list()) if b"Temporary" in m]
    api("DELETE", "/folders", params={"id": inbox["id"]}, expected=400)
    print("PASS folder creation, rename and deletion with standard folders protected")
    connection = imap_login("alice")
    answered(connection.create("Reset"))
    for n in range(3):
        answered(connection.append("Reset", None, None, message(f"Epoch one {n}").as_bytes()))
    connection.logout()
    settled(account)
    reset = folder(account, name="Reset")
    first_ids = {i["id"] for i in all_pages({"folder": reset["id"]})}
    assert len(first_ids) == 3
    connection = imap_login("alice")
    # Replace the mailbox under the same name (GreenMail cannot DELETE a previously selected mailbox).
    assert connection.rename("Reset", "Reset-retired")[0] == "OK"
    answered(connection.create("Reset"))
    for n in range(2):
        answered(connection.append("Reset", None, None, message(f"Epoch two {n}").as_bytes()))
    connection.logout()
    settled(account)
    settled(account)
    items = all_pages({"folder": folder(account, name="Reset")["id"]})
    assert sorted(i["subject"] for i in items) == ["Epoch two 0", "Epoch two 1"] and not {i["id"] for i in items} & first_ids, items
    print("PASS UIDVALIDITY reset discards only that folder's cache and rebuilds without duplicates")
    isolation(account, rich["id"], report["id"], draft_id=scheduled["id"])

def isolation(account, message_id, attachment_message, draft_id):
    for who, org in ((other_actor, "org-first"), (alice_actor, "org-second")):
        assert api("GET", "/accounts", who=who, org=org)["items"] == []
        assert api("GET", "/folders", who=who, org=org)["items"] == []
        assert api("GET", "/messages", params={"view": "all", "q": "pineapples"}, who=who, org=org)["items"] == []
        api("GET", "/message", params={"id": message_id}, who=who, org=org, expected=404)
        api("GET", "/thread", params={"id": message_id}, who=who, org=org, expected=404)
        api("GET", "/attachment", params={"message": attachment_message, "index": 0}, who=who, org=org, expected=404)
        api("POST", "/remote-image", dict(message=message_id, index=0), who=who, org=org, expected=404)
        api("GET", "/draft", params={"id": draft_id}, who=who, org=org, expected=404)
        assert api("POST", "/messages/flags", dict(ids=[message_id], flagged=True), who=who, org=org)["updated"] == []
        api("POST", "/accounts/sync", params={"id": account}, who=who, org=org, expected=404)
        api("DELETE", "/accounts", params={"id": account}, who=who, org=org, headers={"If-Match": '"1"'}, expected=404)
        assert api("GET", "/submissions", who=who, org=org)["items"] == []
        assert api("GET", "/drafts", who=who, org=org)["items"] == []
    assert not api("GET", "/message", params={"id": message_id})["flagged"]
    print("PASS accounts, folders, messages, search, attachments, drafts and submissions are isolated by actor and organization")

def persisted():
    account = load_state()["account"]
    for _ in range(60):
        try:
            api("GET", "/providers")
            break
        except (URLError, OSError, AssertionError):
            time.sleep(1)
    inbox = folder(account, role="inbox")
    before = all_pages({"folder": inbox["id"]})
    settled(account)
    after = all_pages({"folder": inbox["id"]})
    assert len(before) == len(after) and len({i["id"] for i in after}) == len(after)
    print(f"PASS restart recovery kept {len(after)} Inbox messages without duplicates after resynchronization")

def outage():
    account = load_state()["account"]
    sync(account)
    status = wait(lambda: (lambda a: a if a["status"] == "error" else None)(account_status(account)), "outage status", 120)
    assert status["statusCode"] in ("SERVER_TIMEOUT", "CONNECTION_FAILED"), status
    cached = find(account, "Report attached")
    assert api("GET", "/message", params={"id": cached["id"]})["subject"] == "Report attached"
    print(f"PASS outage reported as {status['statusCode']} while cached mail remained readable")

def recovered():
    account = load_state()["account"]
    status = settled(account)
    assert status["status"] == "connected", status
    print("PASS synchronization recovered after the outage")

def preferences(who=alice_actor, org="org-first", value=None, revision=None, expected=200):
    if value is None:
        return api("GET", "/preferences", who=who, org=org)
    headers = {"If-Match": f'"{revision}"'} if revision is not None else None
    return api("PUT", "/preferences", value, who=who, org=org, headers=headers, expected=expected)

def templates():
    """M3-02: reusable templates are kept per member and organization in the preferences document."""
    current = preferences()
    value, revision = current["value"], current["revision"]
    weekly = dict(id=str(uuid4()), name="Weekly update", subject="Weekly update",
                  html='<p>Hello team,</p><p>This week:<script>alert(1)</script></p><img src="x" onerror="alert(1)">')
    created = preferences(value=dict(value, templates=[weekly]), revision=revision)
    assert created["revision"] == revision + 1
    stored = created["value"]["templates"]
    assert [t["name"] for t in stored] == ["Weekly update"] and "script" not in stored[0]["html"] and "onerror" not in stored[0]["html"], stored
    assert "This week:" in stored[0]["html"]
    listed = preferences()
    assert listed["revision"] == created["revision"] and listed["value"]["templates"] == stored
    # Second template, then an update of the first.
    thanks = dict(id=str(uuid4()), name="Thanks", subject="", html="<p>Thank you.</p>")
    both = preferences(value=dict(listed["value"], templates=stored + [thanks]), revision=listed["revision"])
    edited = dict(stored[0], subject="Weekly update (edited)", html="<p>Hello team, edited.</p>")
    updated = preferences(value=dict(both["value"], templates=[edited, thanks]), revision=both["revision"])
    assert [(t["name"], t["subject"]) for t in updated["value"]["templates"]] == [("Weekly update", "Weekly update (edited)"), ("Thanks", "")]
    # A stale revision and a missing revision are refused and change nothing.
    preferences(value=dict(updated["value"], templates=[]), revision=both["revision"], expected=412)
    preferences(value=dict(updated["value"], templates=[]), expected=428)
    # Invalid templates are refused: header injection in the subject, an empty name, more than 50, oversized text.
    for bad in (dict(edited, subject="Hi\r\nBcc: eve@example.test"), dict(edited, name=" "),
                dict(edited, html="x" * (64 * 1024 + 1)), dict(edited, unknown=True)):
        preferences(value=dict(updated["value"], templates=[bad]), revision=updated["revision"], expected=400)
    many = [dict(thanks, id=str(uuid4())) for _ in range(51)]
    preferences(value=dict(updated["value"], templates=many), revision=updated["revision"], expected=400)
    assert preferences()["value"]["templates"] == updated["value"]["templates"]
    # Authorization boundaries: another member of the organization and the same member in another organization
    # neither see nor change these templates; their own preferences are separate documents.
    for who, org in ((other_actor, "org-first"), (alice_actor, "org-second")):
        theirs = preferences(who=who, org=org)
        assert all(t["id"] not in (edited["id"], thanks["id"]) for t in theirs["value"]["templates"]), theirs
    other = preferences(who=other_actor)
    preferences(who=other_actor, value=dict(other["value"], templates=[dict(thanks, id=str(uuid4()), name="Olivia's")]), revision=other["revision"])
    assert preferences()["value"]["templates"] == updated["value"]["templates"]
    assert [t["name"] for t in preferences(who=other_actor)["value"]["templates"]] == ["Olivia's"]
    assert not any(t["name"] == "Olivia's" for t in preferences(who=alice_actor, org="org-second")["value"]["templates"])
    # A request without a valid authorization proof is refused.
    api("GET", "/preferences", headers={"Authorization": "Bearer not-a-proof"}, expected=401)
    # Delete one, then the other.
    after = preferences(value=dict(updated["value"], templates=[thanks]), revision=updated["revision"])
    assert [t["id"] for t in after["value"]["templates"]] == [thanks["id"]]
    emptied = preferences(value=dict(after["value"], templates=[]), revision=after["revision"])
    assert preferences()["value"]["templates"] == [] and emptied["revision"] == after["revision"] + 1
    print("PASS templates created, listed, updated and deleted with revisions; stale, invalid and unsafe templates refused or sanitized; "
          "other members and organizations neither see nor change them")

def productivity():
    templates()
    account = load_state()["account"]
    old = message("Old report", body="Archived quarterly figures")
    old["Date"] = email.utils.format_datetime(email.utils.localtime() - __import__("datetime").timedelta(days=40))
    smtp_send("bob", old)
    settled(account)
    target = wait(lambda: find(account, "Old report"), "old message")
    api("GET", "/message", params={"id": target["id"]})
    current = account_status(account)
    settings = dict(displayName="Alice Example", email="alice@example.test", provider="fixture", username="alice@example.test", retentionDays=30)
    api("PUT", "/accounts", dict(settings, retentionDays=3), params={"id": account}, headers={"If-Match": f'"{current["revision"]}"'}, expected=400)
    assert api("PUT", "/accounts", settings, params={"id": account}, headers={"If-Match": f'"{current["revision"]}"'})["retentionDays"] == 30
    save_state(old_report=target["id"])
    snoozed = find(account, "Bulk 050")
    until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 5))
    api("POST", "/messages/flags", dict(ids=[snoozed["id"]], seen=True, snoozeUntil=until))
    inbox = folder(account, role="inbox")
    assert snoozed["id"] not in {i["id"] for i in all_pages({"folder": inbox["id"]})}
    assert snoozed["id"] in {i["id"] for i in all_pages({"view": "snoozed"})}
    returned = wait(lambda: next((i for i in all_pages({"view": "inbox"}) if i["id"] == snoozed["id"] and not i["seen"]), None), "snooze return", 120)
    assert returned and not returned["snoozedUntil"]
    flags = [f for _, f, m, _ in server_messages("alice") if m["Subject"] == "Bulk 050"][0]
    assert "\\Seen" not in flags, flags
    print("PASS snoozed message left the Inbox and returned unread on the server at the chosen time")
    expired = wait(lambda: api("GET", "/messages", params={"view": "all", "q": "Archived quarterly figures"})["items"] == [], "retention expiry", 120)
    assert expired
    assert api("GET", "/message", params={"id": target["id"]})["body"]["text"].startswith("Archived quarterly figures")
    print("PASS local retention removed old cached content from search while the message remains readable from the server")

def automation():
    account = load_state()["account"]
    archive = folder(account, role="archive")
    rules = [
        dict(id=str(uuid4()), name="Newsletters", matching="any", conditions=[dict(field="from", op="contains", value="dave@example.test"),
             dict(field="subject", op="contains", value="weekly digest")], actions=dict(folder=archive["id"], markRead=True)),
        dict(id=str(uuid4()), name="Urgent", conditions=[dict(field="subject", op="contains", value="urgent")], actions=dict(star=True, stop=True)),
        dict(id=str(uuid4()), name="After stop", conditions=[dict(field="subject", op="contains", value="urgent")], actions=dict(markRead=True)),
        dict(id=str(uuid4()), name="Bulk history", conditions=[dict(field="subject", op="contains", value="Bulk")], actions=dict(star=True)),
    ]
    api("PUT", "/rules", dict(rules=[dict(rules[0], conditions=[])]), params={"account": account}, headers={"If-Match": '"0"'}, expected=400)
    api("PUT", "/rules", dict(rules=[dict(rules[0], actions=dict(folder=str(uuid4())))]), params={"account": account}, headers={"If-Match": '"0"'}, expected=400)
    saved = api("PUT", "/rules", dict(rules=rules), params={"account": account}, headers={"If-Match": '"0"'})
    api("PUT", "/rules", dict(rules=rules), params={"account": account}, headers={"If-Match": '"0"'}, expected=412)
    assert api("GET", "/rules", params={"account": account})["revision"] == saved["revision"] == 1
    smtp_send("dave", message("Your weekly digest", sender="dave", body="Digest"))
    smtp_send("bob", message("URGENT: server room", body="Please look"))
    smtp_send("bob", message("Ordinary note", body="Nothing special"))
    settled(account)
    settled(account)
    inbox_messages = {m[2]["Subject"]: m[1] for m in server_messages("alice")}
    archived = {m[2]["Subject"]: m[1] for m in server_messages("alice", "Archive")}
    assert "Your weekly digest" in archived and "\\Seen" in archived["Your weekly digest"] and "Your weekly digest" not in inbox_messages
    assert "\\Flagged" in inbox_messages["URGENT: server room"] and "\\Seen" not in inbox_messages["URGENT: server room"]
    assert "\\Flagged" not in inbox_messages["Ordinary note"] and "\\Seen" not in inbox_messages["Ordinary note"]
    assert not [s for s, f in inbox_messages.items() if s.startswith("Bulk 05") and "\\Flagged" in f], "rules must not apply to existing mail"
    settled(account)
    assert len([m for m in server_messages("alice", "Archive") if m[2]["Subject"] == "Your weekly digest"]) == 1
    print("PASS ordered rules moved, marked read and starred new Inbox mail with stop semantics, without retroactive or repeated application")

def sharing():
    account = load_state()["account"]
    other = dict(who=other_actor, org="org-first")
    assert api("GET", "/accounts/access", params={"account": account}) == {"shared": "none", "pendingInvitations": 0, "grants": [], "groups": []}
    api("GET", "/accounts/access", params={"account": account}, expected=404, **other)
    assert account not in {a["id"] for a in api("GET", "/accounts", **other)["items"]}
    code = api("POST", "/accounts/invitations", dict(access="read"), params={"account": account})["code"]
    api("POST", "/accounts/join", dict(code=code, label="Alice elsewhere"), who=alice_actor, org="org-second", expected=404)
    joined = api("POST", "/accounts/join", dict(code=code, label="Olivia"), **other)
    assert joined["access"] == "read"
    api("POST", "/accounts/join", dict(code=code, label="Again"), **other, expected=404)
    shared = next(a for a in api("GET", "/accounts", **other)["items"] if a["id"] == account)
    assert shared["access"] == "read" and "imap" not in shared and "username" not in shared
    plain = find(account, "Report attached")
    assert api("GET", "/message", params={"id": plain["id"]}, **other)["subject"] == "Report attached"
    assert any(i["id"] == plain["id"] for i in api("GET", "/messages", params={"view": "inbox", "limit": 100}, **other)["items"])
    assert api("POST", "/messages/flags", dict(ids=[plain["id"]], flagged=True), **other)["updated"] == []
    api("POST", "/drafts", dict(account=account), **other, expected=404)
    api("PUT", "/accounts/access", dict(shared="full"), params={"account": account}, **other, expected=404)
    print("PASS single-use invitation granted read-only access to one member; other organizations, reuse and writes are refused")
    code = api("POST", "/accounts/invitations", dict(access="full"), params={"account": account})["code"]
    assert api("POST", "/accounts/join", dict(code=code.lower().replace("-", " "), label="Olivia"), **other)["access"] == "full"
    draft = api("POST", "/drafts", dict(account=account, fields=dict(to=[dict(address="bob@example.test")], subject="Sent by a delegate",
                html="<p>On behalf of the shared mailbox</p>")), **other, expected=201)
    submission = api("POST", "/send", dict(draft=draft["id"], revision=draft["revision"]), **other, expected=202)
    wait(lambda: next((s for s in api("GET", "/submissions", **other)["items"] if s["id"] == submission["id"] and s["status"] == "relayed"), None), "delegate delivery")
    got = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == "Sent by a delegate"], "delegate message at bob")
    assert "alice@example.test" in got[0][2]["From"]
    assert api("GET", "/submissions")["items"] == [] or all(s["id"] != submission["id"] for s in api("GET", "/submissions")["items"])
    grants = api("GET", "/accounts/access", params={"account": account})["grants"]
    assert [g["label"] for g in grants] == ["Olivia"] and grants[0]["access"] == "full"
    print("PASS full delegate sent as the shared mailbox with real delivery while drafts and outbox stay private to the delegate")
    api("DELETE", "/accounts/access", params={"account": account, "actor": other_actor})
    api("GET", "/message", params={"id": plain["id"]}, **other, expected=404)
    assert account not in {a["id"] for a in api("GET", "/accounts", **other)["items"]}
    api("PUT", "/accounts/access", dict(shared="read"), params={"account": account})
    assert api("GET", "/message", params={"id": plain["id"]}, **other)["subject"] == "Report attached"
    api("PUT", "/accounts/access", dict(shared="none"), params={"account": account})
    api("GET", "/message", params={"id": plain["id"]}, **other, expected=404)
    assert api("GET", "/messages", params={"view": "all", "q": "pineapples"}, who=alice_actor, org="org-second")["items"] == []
    print("PASS revocation and organization-wide sharing take effect on the next request")
    assert api("GET", "/accounts", **other)["accountId"] == other_actor
    for refused in (dict(granteeId=alice_actor, access="read"), dict(granteeId=other_actor, groupId="mail-team", access="read"),
                    dict(granteeId=other_actor, access="owner"), dict(access="read")):
        api("POST", "/accounts/grants", refused, params={"account": account}, expected=400)
    api("POST", "/accounts/grants", dict(granteeId=other_actor, access="read"), params={"account": account}, **other, expected=404)
    api("POST", "/accounts/grants", dict(granteeId=other_actor, access="read", label="Olivia direct"), params={"account": account})
    direct = next(a for a in api("GET", "/accounts", **other)["items"] if a["id"] == account)
    assert direct["access"] == "read" and direct["send"] is False
    api("POST", "/accounts/grants", dict(granteeId=other_actor, access="full", label="Olivia direct"), params={"account": account})
    direct = next(a for a in api("GET", "/accounts", **other)["items"] if a["id"] == account)
    assert direct["access"] == "full" and direct["send"] is True
    api("POST", "/accounts/grants", dict(granteeId=other_actor, access="full"), params={"account": account}, who=alice_actor, org="org-second", expected=404)
    api("DELETE", "/accounts/access", params={"account": account, "actor": other_actor})
    assert account not in {a["id"] for a in api("GET", "/accounts", **other)["items"]}
    print("PASS individual sharing by canonical account ID, with send rights only for individual full access")

def groups_unavailable():
    account = load_state()["account"]
    # Without an organization group the recipient directory refuses the group before Mail's membership check.
    refused = api("POST", "/accounts/grants", dict(groupId="mail-team", access="read"), params={"account": account}, expected=403)
    assert refused["code"] == "ACCESS_DENIED"
    assert api("GET", "/accounts/access", params={"account": account})["groups"] == []
    print("PASS group sharing refused while the group is not available to the organization's sharing directory")

def groups():
    account = load_state()["account"]
    other = dict(who=other_actor, org="org-first")
    # The recipient directory refuses a group that is not admitted for Mail before Mail's own admission check.
    denied = api("POST", "/accounts/grants", dict(groupId="other-team", access="read"), params={"account": account}, expected=403)
    assert denied["code"] == "ACCESS_DENIED"
    api("POST", "/accounts/grants", dict(groupId="mail-team", access="full"), params={"account": account}, **other, expected=404)
    api("POST", "/accounts/grants", dict(groupId="mail-team", access="full"), params={"account": account})
    assert [g["groupId"] for g in api("GET", "/accounts/access", params={"account": account})["groups"]] == ["mail-team"]
    shared = next(a for a in api("GET", "/accounts", **other)["items"] if a["id"] == account)
    assert shared["access"] == "full" and shared["send"] is False and "imap" not in shared
    plain = find(account, "Report attached")
    assert api("GET", "/message", params={"id": plain["id"]}, **other)["subject"] == "Report attached"
    assert api("POST", "/messages/flags", dict(ids=[plain["id"]], flagged=True), **other)["updated"] == [plain["id"]]
    assert api("POST", "/messages/flags", dict(ids=[plain["id"]], flagged=False), **other)["updated"] == [plain["id"]]
    draft = api("POST", "/drafts", dict(account=account, fields=dict(to=[dict(address="bob@example.test")], subject="Group send")), **other, expected=201)
    refused = api("POST", "/send", dict(draft=draft["id"], revision=draft["revision"]), **other, expected=403)
    assert refused["code"] == "SEND_NOT_PERMITTED"
    assert account not in {i["accountId"] for i in api("GET", "/scheduling/senders", **other)["items"]}
    # PRD 0064: the invitation reply follows the same rule instead of waiting in the outbox for ever.
    queued = len(api("GET", "/submissions", **other)["items"])
    refused = api("POST", "/invitation/respond", dict(message=find(account, "Invitation: Planning")["id"], response="accept"), **other, expected=403)
    assert refused["code"] == "SEND_NOT_PERMITTED" and len(api("GET", "/submissions", **other)["items"]) == queued
    api("DELETE", "/draft", params={"id": draft["id"]}, **other, headers={"If-Match": f'"{draft["revision"]}"'}, expected=(200, 204))
    assert account not in {a["id"] for a in api("GET", "/accounts", who=alice_actor, org="org-second")["items"]}
    print("PASS admitted group grant gave a current member read and organize access through the scoped membership check; sending needs individual access")

def groups_withdrawn():
    account = load_state()["account"]
    other = dict(who=other_actor, org="org-first")
    assert account not in {a["id"] for a in api("GET", "/accounts", **other)["items"]}
    api("GET", "/message", params={"id": find(account, "Report attached")["id"]}, **other, expected=404)
    api("DELETE", "/accounts/access", params={"account": account, "group": "mail-team"})
    assert api("GET", "/accounts/access", params={"account": account})["groups"] == []
    print("PASS leaving the group removed group-derived access on the next request")

def ambiguous():
    erin = api("POST", "/accounts", dict(displayName="Erin Example", email="erin@example.test", provider="relay",
               username="erin@example.test", password=PASSWORDS["erin"]), expected=201)
    save_state(erin=erin["id"])
    draft = api("POST", "/drafts", dict(account=erin["id"], fields=dict(to=[dict(address="bob@example.test")], subject="Ambiguous outcome",
                html="<p>Once?</p>")), expected=201)
    submission = api("POST", "/send", dict(draft=draft["id"], revision=draft["revision"]), expected=202)
    unknown = wait_submission(submission["id"], {"unknown"})
    assert unknown["errorCode"] == "OUTCOME_UNKNOWN"
    time.sleep(8)
    again = next(s for s in api("GET", "/submissions")["items"] if s["id"] == submission["id"])
    assert again["status"] == "unknown" and again["attempts"] == 1, again
    delivered = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == "Ambiguous outcome"], "upstream acceptance")
    assert len(delivered) == 1
    api("POST", "/submission/cancel", params={"id": submission["id"]}, expected=409)
    api("POST", "/submission/retry", {}, params={"id": submission["id"]}, expected=409)
    api("POST", "/submission/retry", dict(confirmPossibleDuplicate=True), params={"id": submission["id"]})
    wait_submission(submission["id"], {"relayed"})
    assert len([m for m in server_messages("bob") if m[2]["Subject"] == "Ambiguous outcome"]) == 2
    print("PASS ambiguous SMTP acceptance reported as unknown, never retried automatically, resent only after explicit confirmation")

def greenmail(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = Request("http://mail:8080" + path, method=method, data=data, headers={"Content-Type": "application/json"})
    try:
        # A change of Engine A's mailboxes is a revision that three programs check and take.
        with urlopen(request, timeout=10 if PROVIDER == "greenmail" else 60) as answer:
            return answer.read()
    except HTTPError as error:
        # GreenMail 2.1.8 can fail while writing a response after applying a change; callers verify state.
        assert PROVIDER == "greenmail" and error.code == 500 and method != "GET", (error, error.read())
        return None

def new_login(name, how="renewed"):
    """The login of example.test that goes on for NAME after its own was deleted. GreenMail does not take a deleted login
    back, so there it is another one. Engine A takes the address back, as a new and empty mailbox with a new credential, and
    lets nobody sign in, or send, as another address than the mailbox's own."""
    return f"{name}.{how}@example.test" if PROVIDER == "greenmail" else f"{name}@example.test"

# ---- Capability org.fuzzypeanut.mail.scheduling 1.0.0 (prds/mail-calendar-delivery.md) ----

def calendar(method, organizer, attendees, uid="sched-1@example.test", sequence=0, partstat="NEEDS-ACTION", override=False, extra=()):
    def event(recurrence=None):
        lines = ["BEGIN:VEVENT", f"UID:{uid}", "DTSTAMP:20261207T100000Z", f"SEQUENCE:{sequence}", "DTSTART:20261214T100000Z",
                 "DTEND:20261214T110000Z", "SUMMARY:Synthetic planning", f"ORGANIZER;CN=Organizer:mailto:{organizer}"]
        lines.append(f"RECURRENCE-ID:{recurrence}" if recurrence else "RRULE:FREQ=WEEKLY;COUNT=4")
        lines += [f"ATTENDEE;PARTSTAT={partstat};RSVP=TRUE:mailto:{a}" for a in attendees]
        return lines + list(extra) + ["END:VEVENT"]
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//FuzzyPeanut//Test//EN", f"METHOD:{method}", *event()]
    if override:
        lines += event("20261221T100000Z")
    return "\r\n".join(lines + ["END:VCALENDAR"]) + "\r\n"

def scheduling_request(account, operation=None, method="REQUEST", recipients=("bob@example.test", "carol@example.test"), subject="Invitation: Synthetic planning",
                       note="Synthetic invitation note.", ics=None, sender="alice@example.test"):
    return dict(operationId=operation or str(uuid4()), accountId=account, method=method, recipients=list(recipients), subject=subject, note=note,
                calendar=ics or calendar(method, sender, ["bob@example.test", "carol@example.test"], override=True))

def operation_state(operation, statuses, who=alice_actor, org="org-first", seconds=120):
    return wait(lambda: (lambda o: o if o["submission"]["status"] in statuses else None)(
        api("GET", "/scheduling/message", params={"operation": operation}, who=who, org=org)), f"operation {statuses}", seconds)

def senders(**who):
    return {i["accountId"]: i for i in api("GET", "/scheduling/senders", **who)["items"]}

def received(user, subject):
    return [m for m in server_messages(user) if m[2]["Subject"] == subject]

def scheduling_ambiguous():
    erin = load_state()["erin"]
    request = scheduling_request(erin, recipients=["bob@example.test"], subject="Scheduling ambiguous",
                                 ics=calendar("REQUEST", "erin@example.test", ["bob@example.test"], uid="sched-unknown@example.test"))
    accepted = api("POST", "/scheduling/messages", request, expected=202)
    unknown = operation_state(request["operationId"], {"unknown"})
    assert unknown["submission"]["errorCode"] == "OUTCOME_UNKNOWN"
    time.sleep(8)
    replay = api("POST", "/scheduling/messages", request, expected=200)
    assert replay["submission"]["id"] == accepted["submission"]["id"] and replay["submission"]["status"] == "unknown" and replay["submission"]["attempts"] == 1, replay
    assert len(wait(lambda: received("bob", "Scheduling ambiguous"), "upstream acceptance")) == 1
    refused = api("POST", "/scheduling/message/resubmit", {}, params={"operation": request["operationId"]}, expected=409)
    assert refused["code"] == "DUPLICATE_RISK_UNCONFIRMED"
    again = api("POST", "/scheduling/message/resubmit", dict(confirmPossibleDuplicate=True), params={"operation": request["operationId"]}, expected=202)
    assert again["submission"]["id"] == accepted["submission"]["id"]
    operation_state(request["operationId"], {"relayed"})
    assert len(received("bob", "Scheduling ambiguous")) == 2
    print("PASS ambiguous scheduling delivery is reported as unknown; replay and automatic retry never resend; resubmission needs duplicate-risk confirmation")

def scheduling():
    state = load_state()
    account, erin = state["account"], state["erin"]
    other = dict(who=other_actor, org="org-first")
    mine = senders()
    assert set(mine) >= {account, erin} and mine[account]["address"] == "alice@example.test" and set(mine[account]) == {"accountId", "address", "displayName"}
    assert account not in senders(**other)
    api("POST", "/accounts/grants", dict(granteeId=other_actor, access="read"), params={"account": account})
    assert account not in senders(**other)
    refused = api("POST", "/scheduling/messages", scheduling_request(account), **other, expected=403)
    assert refused["code"] == "SEND_NOT_PERMITTED"
    assert account not in senders(who=alice_actor, org="org-second")
    api("POST", "/scheduling/messages", scheduling_request(account), who=alice_actor, org="org-second", expected=403)
    print("PASS sender identities list only owned and individually full-shared accounts; read, group-derived and other-organization access cannot send")

    cases = [
        ("SENDER_IDENTITY_MISMATCH", scheduling_request(account, ics=calendar("REQUEST", "bob@example.test", ["carol@example.test"]), recipients=["carol@example.test"])),
        ("RECIPIENT_NOT_PARTICIPANT", scheduling_request(account, recipients=["bob@example.test", "dave@example.test"])),
        ("RECIPIENT_NOT_PARTICIPANT", scheduling_request(account, recipients=["alice@example.test"], ics=calendar("REQUEST", "alice@example.test", ["alice@example.test", "bob@example.test"]))),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, method="CANCEL", ics=calendar("REQUEST", "alice@example.test", ["bob@example.test", "carol@example.test"]))),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, ics=calendar("REQUEST", "alice@example.test", ["bob@example.test", "carol@example.test"], extra=["BEGIN:VALARM", "TRIGGER:-PT5M", "END:VALARM"]))),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, ics=calendar("REQUEST", "alice@example.test", ["bob@example.test", "carol@example.test"], override=True).replace("UID:sched-1@example.test\r\nDTSTAMP:20261207T100000Z\r\nSEQUENCE:0\r\nDTSTART:20261214T100000Z\r\nDTEND:20261214T110000Z\r\nSUMMARY:Synthetic planning\r\nORGANIZER;CN=Organizer:mailto:alice@example.test\r\nRECURRENCE", "UID:other@example.test\r\nDTSTAMP:20261207T100000Z\r\nSEQUENCE:0\r\nDTSTART:20261214T100000Z\r\nDTEND:20261214T110000Z\r\nSUMMARY:Synthetic planning\r\nORGANIZER;CN=Organizer:mailto:alice@example.test\r\nRECURRENCE"))),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, ics=calendar("REQUEST", "alice@example.test", ["bob@example.test", "carol@example.test"], override=True).replace("RECURRENCE-ID:20261221T100000Z", "RECURRENCE-ID:next-week"))),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, ics=calendar("REQUEST", "alice@example.test", ["bob@example.test", "carol@example.test"], override=True).replace("RECURRENCE-ID:20261221T100000Z\r\n", ""))),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, ics=calendar("REQUEST", "alice@example.test", ["bob@example.test", "carol@example.test"]).replace("UID:sched-1@example.test\r\n", ""))),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, recipients=["bob@example.test", "BOB@example.test"])),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, ics=calendar("REQUEST", "alice@example.test", ["bob@example.test", "carol@example.test"], extra=["X-PAD:" + "a" * 8000] * 40))),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, ics=calendar("REQUEST", "alice@example.test", ["bob@example.test", "carol@example.test"]).replace("BEGIN:VEVENT", "BEGIN:VTODO\r\nEND:VTODO\r\nBEGIN:VEVENT"))),
        ("INVALID_SCHEDULING_MESSAGE", scheduling_request(account, method="REPLY", recipients=["bob@example.test"], ics=calendar("REPLY", "bob@example.test", ["alice@example.test"], partstat="MAYBE"))),
        ("SENDER_IDENTITY_MISMATCH", scheduling_request(account, method="REPLY", recipients=["bob@example.test"], ics=calendar("REPLY", "bob@example.test", ["carol@example.test"], partstat="ACCEPTED"))),
        ("RECIPIENT_NOT_PARTICIPANT", scheduling_request(account, method="REPLY", recipients=["carol@example.test"], ics=calendar("REPLY", "bob@example.test", ["alice@example.test"], partstat="ACCEPTED"))),
    ]
    for code, request in cases:
        assert api("POST", "/scheduling/messages", request, expected=400)["code"] == code, code
    api("GET", "/scheduling/message", params={"operation": cases[0][1]["operationId"]}, expected=404)
    print("PASS method, UID, recurrence identifiers, organizer, attendee identities, recipients, components and size are validated before anything is queued")

    request = scheduling_request(account)
    accepted = api("POST", "/scheduling/messages", request, expected=202)
    assert set(accepted) == {"operationId", "accountId", "method", "submission"} and accepted["submission"]["status"] == "queued"
    relayed = operation_state(request["operationId"], {"relayed"})
    for user in ("bob", "carol"):
        [(_, _, delivered, raw)] = wait(lambda: received(user, "Invitation: Synthetic planning"), f"invitation at {user}")
        headers = raw.split(b"\r\n\r\n", 1)[0].lower()
        # The boundary is random hexadecimal and can contain "bcc", so look for a Bcc field, not the letters.
        assert delivered["To"] is None and delivered["Cc"] is None and b"\r\nbcc:" not in b"\r\n" + headers and b"carol" not in headers and b"bob@" not in headers, headers
        parts = {p.get_content_type(): p for p in delivered.walk()}
        assert parts["text/calendar"].get_param("method") == "REQUEST" and "UID:sched-1@example.test" in parts["text/calendar"].get_content()
        body = parts["text/plain"].get_content()
        assert "Synthetic invitation note." in body and "Synthetic planning" not in body, body
    save_state(scheduling_operation=request["operationId"], scheduling_submission=accepted["submission"]["id"], scheduling_request=request)
    print("PASS REQUEST delivered through the existing pipeline and approved TLS transport with blind recipients, the caller's note only and the iTIP part")

    replay = api("POST", "/scheduling/messages", request, expected=200)
    assert replay["submission"] == relayed["submission"] or replay["submission"]["id"] == accepted["submission"]["id"] and replay["submission"]["attempts"] == 1
    conflict = api("POST", "/scheduling/messages", dict(request, subject="Changed"), expected=409)
    assert conflict["code"] == "OPERATION_CONFLICT"
    assert api("POST", "/scheduling/message/resubmit", {}, params={"operation": request["operationId"]}, expected=409)["code"] == "RESUBMIT_NOT_ALLOWED"
    time.sleep(4)
    assert len(received("bob", "Invitation: Synthetic planning")) == 1
    print("PASS identical replay returns the current state without sending again; a different request under the same operation is refused")

    api("GET", "/scheduling/message", params={"operation": request["operationId"]}, **other, expected=404)
    api("POST", "/scheduling/message/resubmit", dict(confirmPossibleDuplicate=True), params={"operation": request["operationId"]}, **other, expected=404)
    api("GET", "/scheduling/message", params={"operation": request["operationId"]}, who=alice_actor, org="org-second", expected=404)
    api("POST", "/accounts/grants", dict(granteeId=other_actor, access="full"), params={"account": account})
    assert account in senders(**other)
    delegate = api("POST", "/scheduling/messages", dict(request, subject="Delegate planning"), **other, expected=202)
    assert delegate["submission"]["id"] != accepted["submission"]["id"]
    operation_state(request["operationId"], {"relayed"}, **other)
    assert api("GET", "/scheduling/message", params={"operation": request["operationId"]})["submission"]["id"] == accepted["submission"]["id"]
    api("DELETE", "/accounts/access", params={"account": account, "actor": other_actor})
    api("GET", "/scheduling/message", params={"operation": request["operationId"]}, **other, expected=404)
    assert api("POST", "/scheduling/messages", dict(request, subject="Delegate planning"), **other, expected=403)["code"] == "SEND_NOT_PERMITTED"
    print("PASS operation identifiers are member- and organization-scoped: another member's identical identifier is independent and neither reads nor controls the first")

    reply = scheduling_request(account, method="REPLY", recipients=["bob@example.test"], subject="Accepted: Bob's review",
                               ics=calendar("REPLY", "bob@example.test", ["alice@example.test"], uid="bob-review@example.test", partstat="ACCEPTED"))
    api("POST", "/scheduling/messages", reply, expected=202)
    operation_state(reply["operationId"], {"relayed"})
    [(_, _, answered, _)] = wait(lambda: received("bob", "Accepted: Bob's review"), "reply at the organizer")
    assert answered["To"] == "bob@example.test"
    print("PASS REPLY sent from the attendee's sender identity to its organizer only")

    # Incoming iTIP REPLY messages: data-only, bounded extraction of unverified attendance claims.
    def incoming(sender, subject, ics):
        m = message(subject, sender=sender, body="Calendar reply")
        m.add_alternative(ics, subtype="calendar", params={"method": "REPLY"})
        smtp_send(sender, m)
    incoming("bob", "Accepted: Synthetic planning", calendar("REPLY", "alice@example.test", ["bob@example.test"], sequence=0, partstat="ACCEPTED"))
    incoming("carol", "Tentative: Synthetic planning", calendar("REPLY", "alice@example.test", ["carol@example.test"], sequence=0, partstat="TENTATIVE"))
    incoming("bob", "Forged for Carol", calendar("REPLY", "alice@example.test", ["carol@example.test"], partstat="DECLINED"))
    incoming("bob", "Other organizer", calendar("REPLY", "dave@example.test", ["bob@example.test"], partstat="DECLINED"))
    incoming("bob", "Speaks for others", calendar("REPLY", "alice@example.test", ["bob@example.test", "carol@example.test"], partstat="DECLINED"))
    incoming("bob", "Request not reply", calendar("REQUEST", "alice@example.test", ["bob@example.test"]).replace("METHOD:REQUEST", "METHOD:REPLY")
             .replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED") + "X-TRAILING:outside\r\n")
    for subject in ("Accepted: Synthetic planning", "Tentative: Synthetic planning", "Forged for Carol", "Other organizer", "Speaks for others", "Request not reply"):
        found = wait(lambda: find(account, subject) or settled(account) and None, f"synchronized {subject}", 180)
        api("GET", "/message", params={"id": found["id"]})  # Ensures the body is cached (background caching may also do it).
    page = api("GET", "/scheduling/replies")
    entries = [i for i in page["items"] if i["uid"] == "sched-1@example.test"]
    assert [(i["attendee"], i["partstat"]) for i in entries] == [("bob@example.test", "ACCEPTED"), ("carol@example.test", "TENTATIVE")], page
    assert all(i["assurance"] == "unverified-email" and i["organizer"] == "alice@example.test" and i["accountId"] == account and i["recurrenceId"] is None
               and set(i) == {"cursor", "accountId", "organizer", "uid", "recurrenceId", "sequence", "dtstamp", "attendee", "partstat", "receivedAt", "assurance"}
               for i in entries), entries
    assert len(page["items"]) == 2, page
    first = api("GET", "/scheduling/replies", params={"limit": 1})
    second = api("GET", "/scheduling/replies", params={"after": first["next"], "limit": 1})
    end = api("GET", "/scheduling/replies", params={"after": second["next"]})
    assert first["items"] == page["items"][:1] and second["items"] == page["items"][1:] and end == {"items": [], "next": second["next"]}
    assert api("GET", "/scheduling/replies", params={"after": first["next"], "limit": 1}) == second
    for bad in ("-1", "01", "x", "99999999999999999999"):
        api("GET", "/scheduling/replies", params={"after": bad}, expected=400)
    assert api("GET", "/scheduling/replies", **other)["items"] == []
    assert api("GET", "/scheduling/replies", who=alice_actor, org="org-second")["items"] == []
    # The same message cached again (moved out and back) yields no new entries.
    archive = folder(account, role="archive")
    accepted_reply = find(account, "Accepted: Synthetic planning")
    api("POST", "/messages/move", dict(ids=[accepted_reply["id"]], folder=archive["id"]))
    moved = wait(lambda: find(account, "Accepted: Synthetic planning", role="archive") or settled(account) and None, "archived reply", 120)
    api("POST", "/messages/move", dict(ids=[moved["id"]], folder=folder(account, role="inbox")["id"]))
    back = wait(lambda: (lambda m: m if m and m["id"] != accepted_reply["id"] else None)(find(account, "Accepted: Synthetic planning")) or settled(account) and None,
                "reply back in the Inbox", 120)
    api("GET", "/message", params={"id": back["id"]})
    assert api("GET", "/scheduling/replies") == page
    save_state(reply_page=page)
    print("PASS incoming REPLY claims extracted only for the sender's own attendee and the account's organizer, marked unverified, with durable replay-safe cursor paging")

def scheduling_cancel():
    account = load_state()["account"]
    request = scheduling_request(account, recipients=["bob@example.test"], subject="Scheduling cancelled",
                                 ics=calendar("REQUEST", "alice@example.test", ["bob@example.test"], uid="sched-cancel@example.test"))
    accepted = api("POST", "/scheduling/messages", request, expected=202)
    # The mail server is paused: the transport attempt times out and is retried automatically later.
    waiting = operation_state(request["operationId"], {"queued"}, seconds=240)
    waiting = wait(lambda: (lambda o: o if o["submission"]["attempts"] >= 1 and o["submission"]["status"] == "queued" else None)(
        api("GET", "/scheduling/message", params={"operation": request["operationId"]})), "an automatic transport retry", 240)
    assert waiting["submission"]["errorCode"] in ("SERVER_TIMEOUT", "CONNECTION_FAILED", "TLS_FAILED"), waiting
    api("POST", "/submission/cancel", params={"id": accepted["submission"]["id"]})
    replay = api("POST", "/scheduling/messages", request, expected=200)
    assert replay["submission"]["status"] == "cancelled", replay
    assert api("POST", "/scheduling/message/resubmit", dict(confirmPossibleDuplicate=True), params={"operation": request["operationId"]}, expected=409)["code"] == "RESUBMIT_NOT_ALLOWED"
    save_state(cancelled_operation=request)
    print("PASS a transient transport failure is retried automatically; a cancelled operation stays cancelled on replay and cannot be resubmitted")

def scheduling_failed():
    greenmail("POST", "/api/user", dict(email="frank@example.test", login="frank@example.test", password="frank-secret"))
    frank = api("POST", "/accounts", dict(displayName="Frank Example", email="frank@example.test", provider="fixture",
                username="frank@example.test", password="frank-secret"), expected=201)["id"]
    greenmail("DELETE", "/api/user/frank@example.test")
    request = scheduling_request(frank, recipients=["bob@example.test"], subject="Scheduling after failure", sender="frank@example.test",
                                 ics=calendar("REQUEST", "frank@example.test", ["bob@example.test"], uid="sched-failed@example.test"))
    api("POST", "/scheduling/messages", request, expected=202)
    failed = operation_state(request["operationId"], {"failed"})
    assert failed["submission"]["errorCode"] == "AUTHENTICATION_FAILED" and failed["submission"]["attempts"] == 1, failed
    time.sleep(4)
    assert api("POST", "/scheduling/messages", request, expected=200)["submission"]["status"] == "failed"
    greenmail("POST", "/api/user", dict(email=new_login("frank"), login=new_login("frank"), password="frank-renewed"))
    current = account_status(frank)
    api("PUT", "/accounts", dict(displayName="Frank Example", email="frank@example.test", provider="fixture", username=new_login("frank"),
        password="frank-renewed"), params={"id": frank}, headers={"If-Match": f'"{current["revision"]}"'})
    again = api("POST", "/scheduling/message/resubmit", {}, params={"operation": request["operationId"]}, expected=202)
    assert again["submission"]["status"] == "queued" and again["submission"]["id"] == failed["submission"]["id"]
    operation_state(request["operationId"], {"relayed"})
    assert len(wait(lambda: received("bob", "Scheduling after failure"), "resubmitted delivery")) == 1
    print("PASS a permanent failure is never retried automatically, a replay keeps it failed, and deliberate resubmission sends the same operation once")

def scheduling_persisted():
    state = load_state()
    for _ in range(60):
        try:
            api("GET", "/providers")
            break
        except (URLError, OSError, AssertionError):
            time.sleep(1)
    request = state["scheduling_request"]
    replay = api("POST", "/scheduling/messages", request, expected=200)
    assert replay["submission"]["id"] == state["scheduling_submission"] and replay["submission"]["status"] == "relayed"
    assert api("POST", "/scheduling/messages", dict(request, note="Changed after restart"), expected=409)["code"] == "OPERATION_CONFLICT"
    assert api("POST", "/scheduling/messages", state["cancelled_operation"], expected=200)["submission"]["status"] == "cancelled"
    assert api("GET", "/scheduling/replies") == state["reply_page"]
    assert len(received("bob", "Invitation: Synthetic planning")) == 1
    print("PASS operation identity, request digest, terminal states and reply cursors survive a Mail restart")

def credentials():
    erin = load_state()["erin"]
    greenmail("DELETE", "/api/user/erin@example.test")
    users = json.loads(greenmail("GET", "/api/user"))
    assert not [u for u in users if u.get("email") == "erin@example.test"], users
    sync(erin)
    status = wait(lambda: (lambda a: a if a["status"] == "credentials" else None)(account_status(erin)), "credential failure", 120)
    assert status["statusCode"] == "AUTHENTICATION_FAILED"
    current = account_status(erin)
    update = dict(displayName="Erin Example", email="erin@example.test", provider="fixture", username="erin@example.test")
    assert api("PUT", "/accounts", update, params={"id": erin}, headers={"If-Match": f'"{current["revision"]}"'}, expected=400)["code"] == "PASSWORD_REQUIRED"
    rejected = api("PUT", "/accounts", dict(update, password="still-wrong"), params={"id": erin}, headers={"If-Match": f'"{current["revision"]}"'}, expected=422)
    assert rejected["steps"][0]["code"] == "AUTHENTICATION_FAILED" and account_status(erin)["status"] == "credentials"
    # GreenMail cannot recreate a deleted user whose mailboxes were selected, so renewal uses a new login.
    greenmail("POST", "/api/user", dict(email=new_login("erin"), login=new_login("erin"), password="erin-renewed"))
    assert [u for u in json.loads(greenmail("GET", "/api/user")) if u.get("login") == new_login("erin")]
    api("PUT", "/accounts", dict(update, username=new_login("erin"), password="erin-renewed"), params={"id": erin},
        headers={"If-Match": f'"{current["revision"]}"'})
    status = settled(erin)
    assert status["status"] == "connected" and status["username"] == new_login("erin"), status
    print("PASS expired credentials reported, server changes require the password, and a renewed password reconnects")

# ---- PRD 0062: bounded Sent-copy reconciliation ----
# Grace's IMAP and SMTP go through the relay, which counts her logins and Sent-copy lookups. The runner moves the
# search clock in the database between phases (tests/run.sh), so no test waits for the ten-minute window.

GRACE = dict(displayName="Grace Example", email="grace@example.test", provider="counted", username="grace@example.test")

def relay_counts(user="grace@example.test"):
    with urlopen("http://relay:3080/counts", timeout=10) as answer:
        return json.loads(answer.read()).get(user, dict(logins=0, lookups=0))

def submission(identifier):
    return next(s for s in api("GET", "/submissions", repeat=5)["items"] if s["id"] == identifier)

def sent_copy(identifier, value, seconds=60):
    return wait(lambda: (lambda s: s if s["sentCopy"] == value else None)(submission(identifier)), f"Sent copy {value}", seconds)

def grace_sends(subject):
    draft = api("POST", "/drafts", dict(account=load_state()["grace"], fields=dict(to=[dict(address="bob@example.test")], subject=subject,
                html="<p>Synthetic</p>")), expected=201)
    return api("POST", "/send", dict(draft=draft["id"], revision=draft["revision"]), expected=202)["id"]

def grace_update(**changes):
    current = account_status(load_state()["grace"])
    api("PUT", "/accounts", {**GRACE, **changes}, params={"id": current["id"]}, headers={"If-Match": f'"{current["revision"]}"'})

def reconcile_folderless():
    """R-5: an ambiguous send from an account without a Sent folder has no copy to look for. Its resend does."""
    save_state(grace=api("POST", "/accounts", dict(GRACE, password=PASSWORDS["grace"], sentCopy="append"), expected=201)["id"])
    settled(load_state()["grace"])
    folderless = greenmail_only("mailbox-without-sent")
    assert (folder(load_state()["grace"], role="sent") is None) == folderless
    identifier = grace_sends("Folderless")
    wait_submission(identifier, {"unknown"})
    if folderless:
        sent_copy(identifier, "not-applicable")
    api("POST", "/submission/retry", dict(confirmPossibleDuplicate=True), params={"id": identifier})
    assert sent_copy(identifier, "reconciled")["status"] == "relayed"
    assert len([m for m in server_messages("grace", "Sent") if m[2]["Subject"] == "Folderless"]) == 1
    save_state(reconciled=identifier)
    print(f"PASS resending a message{' that had no Sent folder creates the folder,' if folderless else ''} appends one copy and confirms it")

def reconcile_unknown():
    """The relay has restarted, so it cuts this submission after DATA."""
    settled(load_state()["grace"])
    before = relay_counts()["lookups"]
    identifier = grace_sends("Unknown copy")
    unknown = wait_submission(identifier, {"unknown"})
    wait(lambda: relay_counts()["lookups"] >= before + 3, "three lookups", 60)
    current = submission(identifier)
    assert (current["status"], current["sentCopy"], current["updatedAt"]) == ("unknown", "pending", unknown["updatedAt"]), current
    save_state(unknown=identifier, unknown_updated=unknown["updatedAt"])
    print("PASS three lookups that found nothing left an ambiguous submission's updatedAt unchanged")

def finished(identifier, status):
    """The runner has moved the clock past the window: one more lookup ends the search."""
    current = sent_copy(identifier, "missing")
    assert current["status"] == status, current
    before = relay_counts()["lookups"]
    time.sleep(12)
    assert relay_counts()["lookups"] == before, "lookups continued after the search ended"
    return current

def reconcile_unknown_missing():
    state = load_state()
    current = finished(state["unknown"], "unknown")
    assert current["updatedAt"] == state["unknown_updated"], current
    print("PASS an ambiguous submission's search ended as missing, stayed unknown and made no further lookup")

def reconcile_resent():
    identifier = load_state()["unknown"]
    api("POST", "/submission/retry", dict(confirmPossibleDuplicate=True), params={"id": identifier})
    assert sent_copy(identifier, "reconciled")["status"] == "relayed"
    assert len([m for m in server_messages("grace", "Sent") if m[2]["Subject"] == "Unknown copy"]) == 1
    print("PASS resending a message whose copy was missing appends one copy and confirms it")

def reconcile_relayed():
    """The account says that its provider saves sent mail, but this one does not."""
    grace_update(sentCopy="server")
    settled(load_state()["grace"])
    before = relay_counts()["lookups"]
    identifier = grace_sends("Never saved")
    relayed = wait_submission(identifier, {"relayed"})
    wait(lambda: relay_counts()["lookups"] >= before + 3, "three lookups", 60)
    current = submission(identifier)
    assert (current["sentCopy"], current["updatedAt"]) == ("pending", relayed["updatedAt"]), current
    # Lookups 2, 7, 14 and 28 seconds after delivery: the former loop made one about every 2 seconds.
    time.sleep(10)
    assert relay_counts()["lookups"] <= before + 5, relay_counts()
    save_state(relayed=identifier, relayed_updated=relayed["updatedAt"])
    print("PASS lookups for a delivered message back off and leave its updatedAt unchanged")

def reconcile_relayed_missing():
    state = load_state()
    current = finished(state["relayed"], "relayed")
    assert current["updatedAt"] == state["relayed_updated"], current
    print("PASS a delivered message's search ended as missing and made no further lookup")

def reconcile_offline_send():
    save_state(offline=grace_sends("Server offline"))
    wait_submission(load_state()["offline"], {"relayed"})

def reconcile_refused():
    """R-4: the server refuses the stored password while a search is open."""
    identifier = grace_sends("Password refused")
    wait_submission(identifier, {"relayed"})
    greenmail("DELETE", "/api/user/grace@example.test")
    grace = load_state()["grace"]
    status = wait(lambda: (lambda a: a if a["status"] == "credentials" else None)(account_status(grace)), "refused credentials", 120)
    assert status["statusCode"] == "AUTHENTICATION_FAILED"
    before = relay_counts()
    time.sleep(20)
    assert relay_counts() == before, (before, relay_counts())
    assert submission(identifier)["sentCopy"] == "pending"
    greenmail("POST", "/api/user", dict(email=new_login("grace"), login=new_login("grace"), password="grace-renewed"))
    grace_update(username=new_login("grace"), password="grace-renewed", sentCopy="append")
    sent_copy(identifier, "reconciled", 150)  # the new login has no Sent folder until the next synchronization
    print("PASS refused credentials stopped every login for the account; renewed credentials resumed the search and kept a Sent copy")

# ---- PRD 0063: retrying a failed send keeps draft edits ----
# A deleted login makes the server refuse Grace's submissions, which is a permanent failure.

def write_draft(subject, text="First version", payload=None):
    draft = api("POST", "/drafts", dict(account=load_state()["grace"], fields=dict(to=[dict(address="bob@example.test")], subject=subject,
                html=f"<p>{text}</p>")), expected=201)
    if payload is not None:
        upload(draft["id"], "kept.bin", payload)
    return read_draft(draft["id"])

def read_draft(identifier, expected=200):
    return api("GET", "/draft", params={"id": identifier}, expected=expected)

def save_draft(draft, expected=200, **fields):
    return api("PUT", "/draft", dict(to=draft["to"], subject=draft["subject"], html=draft["html"]) | fields, params={"id": draft["id"]},
               headers={"If-Match": f'"{draft["revision"]}"'}, expected=expected)

def send_draft(draft, expected=202):
    return api("POST", "/send", dict(draft=draft["id"], revision=draft["revision"]), expected=expected)

def retry_submission(identifier, expected=200):
    return api("POST", "/submission/retry", {}, params={"id": identifier}, expected=expected)

def refuse_grace():
    login = account_status(load_state()["grace"])["username"]
    greenmail("DELETE", f"/api/user/{login}")

def readmit_grace(name, synchronize=True):
    """GreenMail does not take back a deleted login, so the account continues with a new one."""
    login = new_login("grace", name)
    greenmail("POST", "/api/user", dict(email=login, login=login, password=f"grace-{name}"))
    grace_update(username=login, password=f"grace-{name}", sentCopy="append")
    if synchronize:
        settled(load_state()["grace"])

def bodies(subject):
    return [m[2].get_body(preferencelist=("plain", "html")).get_content() for m in received("bob", subject)]

def retry_failed():
    """R-1, R-3 and R-5: what a failure leaves behind, and what an edited or moved draft allows."""
    drafts = dict(unchanged=write_draft("Retry unchanged", payload=b"kept" * 1000), edited=write_draft("Retry edited"),
                  attached=write_draft("Retry attached"), moved=write_draft("Retry moved"), legacy=write_draft("Retry legacy"))
    refuse_grace()
    sent = {name: send_draft(draft)["id"] for name, draft in drafts.items()}
    for name, draft in drafts.items():
        assert wait_submission(sent[name], {"failed"})["errorCode"] == "AUTHENTICATION_FAILED"
        now = read_draft(draft["id"])
        assert (now["state"], now["revision"], now["html"]) == ("editing", draft["revision"] + 1, draft["html"]), now
        drafts[name] = now
    # R-3: an edited draft, also when only its attachments changed.
    save_draft(drafts["edited"], html="<p>Corrected version</p>")
    upload(drafts["attached"]["id"], "added.bin", b"added")
    for name in ("edited", "attached"):
        before = read_draft(drafts[name]["id"])
        assert retry_submission(sent[name], expected=409)["code"] == "DRAFT_CHANGED"
        assert read_draft(drafts[name]["id"]) == before and submission(sent[name])["status"] == "failed"
        drafts[name] = before
    # R-5: the same draft sent from another account.
    save_draft(drafts["moved"], account=load_state()["account"])
    moved = send_draft(read_draft(drafts["moved"]["id"]))
    assert moved["id"] != sent["moved"], moved
    wait_submission(moved["id"], {"relayed"})
    assert submission(sent["moved"])["status"] == "cancelled"
    assert retry_submission(sent["moved"], expected=409)["code"] == "RETRY_NOT_ALLOWED"
    readmit_grace("again")
    assert send_draft(drafts["edited"])["id"] == sent["edited"]
    wait_submission(sent["edited"], {"relayed"})
    time.sleep(5)
    assert len(bodies("Retry edited")) == 1 and "Corrected version" in bodies("Retry edited")[0], bodies("Retry edited")
    assert len(bodies("Retry moved")) == 1 and not bodies("Retry attached")
    save_state(retry={name: dict(draft=drafts[name], submission=sent[name]) for name in drafts})
    print("PASS a failure reopens its draft; an edited draft is not sent by a retry and is delivered once from the editor; sending from another account cancels the failed attempt")

def retry_unrecorded():
    """The runner has removed the recorded revision, as for a submission that failed before the upgrade."""
    legacy = load_state()["retry"]["legacy"]
    assert retry_submission(legacy["submission"], expected=409)["code"] == "DRAFT_CHANGED"
    api("DELETE", "/draft", params={"id": legacy["draft"]["id"]}, headers={"If-Match": f'"{legacy["draft"]["revision"]}"'})
    retry_submission(legacy["submission"])
    wait_submission(legacy["submission"], {"relayed"})
    assert len(bodies("Retry legacy")) == 1
    print("PASS a failure without a recorded draft revision is sent again only after its draft was discarded")

def retry_locked():
    """R-2: the server is paused, so the retried message is still being sent."""
    kept = load_state()["retry"]["unchanged"]
    retry_submission(kept["submission"])
    draft = read_draft(kept["draft"]["id"])
    assert (draft["state"], draft["revision"]) == ("submitted", kept["draft"]["revision"]), draft
    attachment = draft["attachments"][0]["id"]
    for refused in (save_draft(draft, expected=409, html="<p>Too late</p>"),
                    api("DELETE", "/draft/attachment", params={"id": attachment}, expected=409),
                    api("PUT", "/draft/attachment", dict(data="AAAA"), params={"id": attachment, "offset": 0}, expected=409),
                    api("POST", "/draft/attachments", dict(name="late.bin", contentType="application/octet-stream", size=1), params={"draft": draft["id"]}, expected=409)):
        assert refused["code"] == "DRAFT_SUBMITTED", refused
    assert send_draft(draft, expected=200)["id"] == kept["submission"]
    other = write_draft("Retry editing")
    save_state(editing=dict(draft=other["id"], submission=send_draft(other)["id"]))
    print("PASS a retry locks its draft: saves and attachment changes are refused, and sending it again returns the same submission")

def retry_delivered():
    state = load_state()
    kept, editing = state["retry"]["unchanged"], state["editing"]
    wait_submission(kept["submission"], {"relayed"})
    wait_submission(editing["submission"], {"relayed"})
    got = received("bob", "Retry unchanged")
    assert len(got) == 1 and next(got[0][2].iter_attachments()).get_payload(decode=True) == b"kept" * 1000
    read_draft(kept["draft"]["id"], expected=404)
    assert read_draft(editing["draft"])["state"] == "editing"
    print("PASS the retried message was delivered once with its attachment and its draft removed; a draft that was being edited survived a delivery")

def retry_found():
    """R-6: the relay has restarted, so it cuts this submission after DATA. The message then appears in Sent."""
    draft = write_draft("Retry found")
    identifier = send_draft(draft)["id"]
    wait_submission(identifier, {"unknown"})
    assert read_draft(draft["id"])["state"] == "submitted"
    wait(lambda: received("bob", "Retry found"), "the ambiguous delivery")
    user = new_login("grace", "again").split("@")[0]
    PASSWORDS[user] = "grace-again"
    connection = imap_login(user)
    if folder(load_state()["grace"], role="sent") is None:
        api("POST", "/folders", dict(account=load_state()["grace"], name="Sent"))
    sent = folder(load_state()["grace"], role="sent")["name"]
    status, detail = connection.append(f'"{sent}"', "(\\Seen)", None, received("bob", "Retry found")[0][3])
    connection.logout()
    assert status == "OK", detail
    assert sent_copy(identifier, "reconciled", 120)["status"] == "relayed"
    read_draft(draft["id"], expected=404)
    print("PASS finding an ambiguous message in Sent resolved it as sent and removed its draft")

def retry_interrupted():
    """R-1: the runner has made the database refuse to reopen a draft, so recording this failure cannot complete."""
    draft = write_draft("Retry interrupted")
    refuse_grace()
    identifier = send_draft(draft)["id"]
    wait(lambda: account_status(load_state()["grace"])["status"] == "credentials", "the refused login")
    time.sleep(3)
    assert submission(identifier)["status"] == "sending" and read_draft(draft["id"])["state"] == "submitted"
    save_state(interrupted=dict(draft=draft["id"], submission=identifier))

def retry_recovered():
    state = load_state()["interrupted"]
    wait_submission(state["submission"], {"failed"})
    assert read_draft(state["draft"])["state"] == "editing"
    readmit_grace("last")
    retry_submission(state["submission"])
    wait_submission(state["submission"], {"relayed"})
    assert len(bodies("Retry interrupted")) == 1
    print("PASS a failure and the reopening of its draft are recorded together or not at all")

# ---- PRD 0064: one definition of send permission for requests and the delivery worker ----
# Olivia uses Grace's mailbox (owned by Alice) with whatever access each check gives her.
OLIVIA = dict(who=other_actor, org="org-first")

def olivia_access(shared="none", grant=None):
    account = load_state()["grace"]
    api("PUT", "/accounts/access", dict(shared=shared), params={"account": account})
    if any(g["actor"] == other_actor for g in api("GET", "/accounts/access", params={"account": account})["grants"]):
        api("DELETE", "/accounts/access", params={"account": account, "actor": other_actor})
    if grant:
        code = api("POST", "/accounts/invitations", dict(access=grant), params={"account": account})["code"]
        api("POST", "/accounts/join", dict(code=code, label="Olivia"), **OLIVIA)

def olivia_sends(subject, seconds=0):
    draft = api("POST", "/drafts", dict(account=load_state()["grace"], fields=dict(to=[dict(address="bob@example.test")], subject=subject,
                html="<p>Synthetic</p>")), expected=201, **OLIVIA)
    body = dict(draft=draft["id"], revision=draft["revision"])
    if seconds:
        body["sendAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + seconds))
    return dict(draft=draft["id"], submission=api("POST", "/send", body, expected=202, **OLIVIA)["id"])

def olivia_submission(identifier, statuses=None, seconds=60):
    def current():
        found = next((s for s in api("GET", "/submissions", repeat=5, **OLIVIA)["items"] if s["id"] == identifier), None)
        return found if found and (not statuses or found["status"] in statuses) else None
    return wait(current, f"submission {statuses}", seconds)

def smtp_connections():
    return relay_counts("smtp")

def authority_table():
    """R-1 and R-7: the account list, the sender identities and an invitation reply agree for every kind of access."""
    account = load_state()["grace"]
    login = account_status(account)["username"]
    invitation = message("Invitation: Authority", body="You are invited")
    invitation.replace_header("To", login)
    invitation.add_alternative(calendar("REQUEST", "bob@example.test", ["grace@example.test"], uid="authority@example.test"),
                               subtype="calendar", params={"method": "REQUEST"})
    smtp_send("bob", invitation)
    settled(account)
    invite = wait(lambda: next((m for m in api("GET", "/messages", params={"folder": folder(account, role="inbox")["id"], "limit": 50})["items"]
                                if m["subject"] == "Invitation: Authority"), None), "the invitation")["id"]
    def respond(expected, **who):
        return api("POST", "/invitation/respond", dict(message=invite, response="accept"), expected=expected, **who)
    def outbox(**who):
        return len(api("GET", "/submissions", **who)["items"])
    replies = 0
    for shared, grant, listed, send in (("none", None, False, False), ("read", None, True, False), ("full", None, True, True),
                                        ("none", "read", True, False), ("none", "full", True, True)):
        olivia_access(shared, grant)
        seen = next((a for a in api("GET", "/accounts", **OLIVIA)["items"] if a["id"] == account), None)
        assert (seen is not None) == listed and bool(seen and seen["send"]) == send, (shared, grant, seen)
        assert (account in {i["accountId"] for i in api("GET", "/scheduling/senders", **OLIVIA)["items"]}) == send, (shared, grant)
        before = outbox(**OLIVIA)
        answer = respond(202 if send else 403 if listed else 404, **OLIVIA)
        assert send or answer["code"] == ("SEND_NOT_PERMITTED" if listed else "NOT_FOUND"), answer
        assert outbox(**OLIVIA) == before + (1 if send else 0)
        if send:
            olivia_submission(answer["submission"], {"relayed"})
            replies += 1
    olivia_access()
    respond(404, who=alice_actor, org="org-second")
    wait_submission(respond(202)["submission"], {"relayed"})
    wait(lambda: len(received("bob", "Accepted: Synthetic planning")) >= replies + 1, "the replies")
    print("PASS owners, organization-wide full sharing and individual full access can answer an invitation; read access and other organizations cannot, and nothing is queued for them")

def authority_withdrawn():
    """R-2 and R-3: access is withdrawn from a failed and from a scheduled message."""
    olivia_access(grant="full")
    refuse_grace()
    failed = olivia_sends("Authority failed")
    before = olivia_submission(failed["submission"], {"failed"})
    readmit_grace("held")
    scheduled = olivia_sends("Authority scheduled", 40)
    assert olivia_submission(scheduled["submission"])["status"] == "scheduled"
    olivia_access()
    refused = api("POST", "/submission/retry", {}, params={"id": failed["submission"]}, expected=403, **OLIVIA)
    assert refused["code"] == "SEND_NOT_PERMITTED" and olivia_submission(failed["submission"]) == before
    connections = smtp_connections()
    ended = olivia_submission(scheduled["submission"], {"failed"}, 90)
    moment = lambda value: __import__("datetime").datetime.fromisoformat(value.replace("Z", "+00:00"))
    assert ended["errorCode"] == "SEND_NOT_PERMITTED" and ended["attempts"] == 0, ended
    assert (moment(ended["updatedAt"]) - moment(ended["notBefore"])).total_seconds() < 10, ended
    assert smtp_connections() == connections
    assert api("GET", "/draft", params={"id": scheduled["draft"]}, **OLIVIA)["state"] == "editing"
    print("PASS a retry without send permission is refused unchanged; a due message whose sender lost access fails with the reason, without a connection, and its draft reopens")

def authority_stuck():
    """R-4: the runner has put back what earlier versions left: a message that waited for permission for months."""
    wait(lambda: ready(), "Mail")
    stuck = next(s for s in api("GET", "/submissions", **OLIVIA)["items"] if s["subject"] == "Authority scheduled")
    assert olivia_submission(stuck["id"], {"failed"})["errorCode"] == "SEND_NOT_PERMITTED"
    olivia_access(grant="full")
    time.sleep(12)
    assert olivia_submission(stuck["id"])["status"] == "failed" and not received("bob", "Authority scheduled")
    print("PASS a message left waiting by an earlier version fails after the upgrade and is not sent when access is granted later")

def ready():
    try:
        return api("GET", "/providers")
    except (URLError, ConnectionError, AssertionError, OSError):
        return None

def answering():
    """The service was started again: it answers within a minute, or the suite stops here."""
    for _ in range(60):
        if ready() is not None:
            return
        time.sleep(1)
    raise AssertionError("the service did not answer within 60 seconds of its start")

def relay_control(path):
    with urlopen("http://relay:3080" + path, timeout=10) as answer:
        return json.loads(answer.read())

def sessions(sender, since=0):
    """What the relay saw of the sender's SMTP sessions: start, body and end."""
    return [e[2] for e in relay_control("/events") if e[1] == sender and e[0] >= since]

def authority_held(subject):
    """Olivia's message is held by the relay at its first recipient ("gate-..."), after Mail has claimed it, until the
    relay's gate is opened (authority_passed). Not for a number of seconds: what the test does meanwhile must be done
    before the body however slow the machine is, or the message is rightly sent and the test says nothing."""
    relay_control("/gate")
    draft = api("POST", "/drafts", dict(account=load_state()["grace"], fields=dict(to=[dict(address=f"{r}@example.test") for r in ("gate-a", "bob")],
                subject=subject, html="<p>Synthetic</p>")), expected=201, **OLIVIA)
    started = time.time()
    identifier = api("POST", "/send", dict(draft=draft["id"], revision=draft["revision"]), expected=202, **OLIVIA)["id"]
    save_state(held=dict(started=started, draft=draft["id"], submission=identifier))
    wait(lambda: "held" in sessions("grace@example.test", started), "the delivery to be held at its first recipient", 60, 0.2)

def authority_passed():
    """The relay lets the held delivery go on: Mail's next step is the body."""
    relay_control("/pass")

def authority_revoked():
    """Access is withdrawn after the delivery has started but before its body: nothing is sent."""
    olivia_access(grant="full")
    authority_held("Authority revoked")
    held = load_state()["held"]
    olivia_access()
    authority_passed()
    ended = olivia_submission(held["submission"], {"failed"}, 30)
    assert ended["errorCode"] == "SEND_NOT_PERMITTED", ended
    assert "body" not in sessions("grace@example.test", held["started"]) and not received("bob", "Authority revoked")
    assert api("GET", "/draft", params={"id": held["draft"]}, **OLIVIA)["state"] == "editing"
    olivia_access(grant="full")
    print("PASS access withdrawn while a delivery was running stopped it before the body and reopened the draft")

def authority_expiring():
    authority_held("Authority expiring")

def authority_resumed():
    held = load_state()["held"]
    assert "body" not in sessions("grace@example.test", held["started"])
    assert olivia_submission(held["submission"], {"relayed"}, 60)["attempts"] == 1
    assert len(received("bob", "Authority expiring")) == 1
    print("PASS a background authorization that expired during a delivery put the message back to wait, and it was sent once after renewal")

def authority_waiting():
    """R-5: the runner now lets the background authorization of the sender, then of the owner, expire."""
    save_state(waiting=olivia_sends("Authority waiting", 12)["submission"])

def authority_renewed():
    # A request by each of them renews their background authorization.
    api("GET", "/accounts")
    olivia_submission(load_state()["waiting"], {"relayed"})
    subject = "Authority waiting"
    count = load_state().get("waited", 0) + 1
    save_state(waited=count)
    assert len(received("bob", subject)) == count
    print("PASS a message waits, without failing, while a background authorization is expired, and is sent once after it is renewed")

# ---- PRD 0098: background work follows the member's current access (background-access.sh) ----
ACCESS = dict(send="access-send@example.test", sync="access-sync@example.test")

def background_policies():
    current = policy("org-first", [alice_actor, other_actor])
    variants = dict(current=current, organization={**current, "organization": {"allow": []}},
        grant={**current, "entitlements": [e for e in current["entitlements"] if e["actorId"] != alice_actor]},
        member=policy("org-first", [other_actor]),
        denied={**current, "entitlements": [*current["entitlements"], dict(actorId=alice_actor, action=action, effect="deny", resource=resource("org-first"))]})
    for name, content in variants.items():
        write("policy-access-" + name, content)

def background_setup():
    wait(ready, "Mail")
    accounts = {}
    for name, provider in (("send", "relay"), ("sync", "counted")):
        login = ACCESS[name]
        greenmail("POST", "/api/user", dict(email=login, login=login, password="synthetic"))
        accounts[name] = api("POST", "/accounts", dict(displayName="Access", email=login, provider=provider, username=login, password="synthetic",
                             sentCopy="server"), expected=201)["id"]
        settled(accounts[name])
    save_state(access=accounts)
    # A fresh relay cuts its first submission after DATA; that is not what these checks are about.
    wait_submission(access_sends("Access first"), {"unknown", "relayed"})

def access_sends(subject, *before, later=False, account=None):
    draft = api("POST", "/drafts", dict(account=account or load_state()["access"]["send"], fields=dict(to=[dict(address=f"{r}@example.test") for r in (*before, "bob")],
                subject=subject, html="<p>Synthetic</p>")), expected=201)
    body = dict(draft=draft["id"], revision=draft["revision"])
    if later:
        body["sendAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))
    return api("POST", "/send", body, expected=202)["id"]

def background_sends():
    """Messages that the runner lets become due one second after another."""
    for n in range(30):
        access_sends(f"Access {sys.argv[2]} {n:02d}", later=True)

# Members with access who have older work than Alice (320, so that they fill four questions to the platform).
CROWD = [str(uuid5(NAMESPACE_DNS, f"crowd{n:03d}.example.test")) for n in range(320)]

def background_crowd(**more):
    write("policy-access-crowd", policy("org-first", [alice_actor, other_actor, *CROWD]))
    background_account_withdraw({alice_actor: "Alice Example", other_actor: "Olivia Other", **{who: "Crowd" for who in CROWD}, **more})

def background_crowd_slow():
    """Four questions then take longer than the four seconds for which an answer is valid."""
    background_crowd(delaySeconds=1.5)

def background_crowd_ids():
    print("{" + ",".join(CROWD) + "}")

def background_healthy():
    """Alice's first mailbox sends through the mail server itself, not through the relay."""
    sent = wait_submission(access_sends("Access healthy", account=load_state()["account"]), {"relayed"}, 30)
    assert delay(sent) < 15, sent

def background_health():
    """Health answers at once while the platform does not."""
    background, slowest = health_answers()
    assert background["unansweredChecks"] > 0 and slowest < 1, (background, slowest)

def background_health_locked():
    """Nor does it count mailboxes when it is asked: the runner has locked the table that the count needs."""
    background, slowest = health_answers()
    assert isinstance(background["pausedMembers"], int) and slowest < 1, (background, slowest)

def health_answers():
    tls = ssl.create_default_context(cafile=root / "ca.crt")
    tls.load_cert_chain(root / "tls.crt", root / "tls.key")
    slowest = 0
    for _ in range(40):
        started = time.time()
        with urlopen(Request("https://client:8080/health"), context=tls, timeout=10) as answer:
            background = json.loads(answer.read())["background"]
        slowest = max(slowest, time.time() - started)
        time.sleep(.1)
    return background, slowest

def background_late():
    for subject in ("Access late", "Access almost"):
        access_sends(subject, later=True)

def background_late_choice():
    late = next(s for s in api("GET", "/submissions")["items"] if s["subject"] == "Access late")
    assert (late["status"], late["errorCode"]) == ("failed", "ACCESS_PAUSED") and not received("bob", "Access late"), late
    assert api("GET", "/draft", params={"id": late["draftId"]})["state"] == "editing"
    api("POST", "/submission/retry", {}, params={"id": late["id"]})
    wait_submission(late["id"], {"relayed"})
    assert len(received("bob", "Access late")) == len(received("bob", "Access almost")) == 1

def background_late_many():
    """Mail has just started, and this may be the first that it hears of the member since access returned."""
    wait(ready, "Mail")
    api("GET", "/accounts")

def background_newer():
    access_sends("Access newer", later=True)

def background_newer_request():
    """The member's request does not wait for the end of what the runner holds up."""
    started = time.time()
    api("GET", "/accounts")
    assert 2 <= time.time() - started < 10, time.time() - started

def background_last():
    """When the relay last received a message body from the sending mailbox."""
    print(max((e[0] for e in relay_control("/events") if e[1] == ACCESS["send"] and e[2] == "body"), default=0))

def background_received():
    reason = sys.argv[2]
    subjects = [f"Access {reason}"] if reason in ("held", "cut") else [f"Access {reason} {n:02d}" for n in range(30)]
    found = [m[2]["Subject"] for m in server_messages("bob")]
    assert all(found.count(subject) == 1 for subject in subjects), found
    # The member sees no trace of the pause once it is over, and neither does the health data.
    assert not any(a.get("paused") for a in api("GET", "/accounts")["items"])

def background_cut():
    """A delivery whose connection ends while it is held at its first recipient, as the mail server ends a silent one."""
    relay_control("/gate")
    started = time.time()
    access_sends("Access cut", "gate-a")
    wait(lambda: "held" in sessions(ACCESS["send"], started), "the delivery to be held at its first recipient", 60, 0.2)
    relay_control("/drop")
    wait(lambda: next(s for s in api("GET", "/submissions")["items"] if s["subject"] == "Access cut")["status"] == "queued", "the failed attempt", 60, 0.5)
    assert "body" not in sessions(ACCESS["send"], started) and not received("bob", "Access cut")

def background_hosted():
    for subject in ("Access away", "Access withdrawn"):
        access_sends(subject, later=True)

def background_hosted_received():
    assert len(received("bob", "Access away")) == 1 and not received("bob", "Access withdrawn")

def background_held():
    relay_control("/gate")
    started = time.time()
    access_sends("Access held", "gate-a")
    save_state(accessHeld=started)
    wait(lambda: "held" in sessions(ACCESS["send"], started), "the delivery to be held at its first recipient", 60, 0.2)

def background_not_sent():
    assert "body" not in sessions(ACCESS["send"], load_state()["accessHeld"]) and not received("bob", "Access held")

def background_stall():
    relay_control("/imap/stall")

def background_resume():
    relay_control("/imap/resume")

def background_account_withdraw(names=None):
    # Identity's projection returns enabled accounts only. Written in place: the stub has this file mounted.
    (root / "identity-names.json").write_text(json.dumps(names or {other_actor: "Olivia Other"}))

def background_account_restore():
    background_account_withdraw({alice_actor: "Alice Example", other_actor: "Olivia Other"})

def background_remove():
    for account in load_state()["access"].values():
        api("DELETE", "/accounts", params={"id": account}, headers={"If-Match": f'"{account_status(account)["revision"]}"'}, expected=(200, 204))

# ---- PRD 0065: independent deliveries with claims ----
# The lanes are accounts with their own logins on four SMTP hosts: the mail server and three names of the relay. The runner
# has restarted Mail with a claim of 20 seconds.

LANES = {**{f"lane{n}": "relay" for n in range(1, 6)}, **{f"lane{n}": "relay2" for n in range(6, 11)}, "lane11": "relay3", "lane12": "relay3",
         "steady": "fixture"}

def lane_sends(lane, subject, *before, at=None):
    """Send to Bob, after recipients that make the relay wait."""
    draft = api("POST", "/drafts", dict(account=load_state()["lanes"][lane], fields=dict(to=[dict(address=f"{r}@example.test") for r in (*before, "bob")],
                subject=subject, html="<p>Synthetic</p>")), expected=201)
    body = dict(draft=draft["id"], revision=draft["revision"])
    if at:
        body["sendAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))
    return api("POST", "/send", body, expected=202)["id"]

def delay(item):
    moment = lambda value: __import__("datetime").datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (moment(item["updatedAt"]) - moment(item["notBefore"])).total_seconds()

def relay_state():
    print("relay:", json.dumps(relay_control("/counts")), json.dumps([[round(e[0] - time.time()), *e[1:]] for e in relay_control("/events")[-12:]]))

def isolation_setup():
    wait(ready, "Mail")
    lanes = {}
    for lane, provider in LANES.items():
        login = f"{lane}@example.test"
        greenmail("POST", "/api/user", dict(email=login, login=login, password="synthetic"))
        lanes[lane] = api("POST", "/accounts", dict(displayName=lane.title(), email=login, provider=provider, username=login, password="synthetic",
                          sentCopy="server"), expected=201)["id"]
    save_state(lanes=lanes)
    # A fresh relay cuts its first submission after DATA; that is not what these checks are about.
    wait_submission(lane_sends("lane1", "Isolation first"), {"unknown", "relayed"})

def isolation_stalled():
    """R-3 and R-6: a stalled SMTP server, then a stalled IMAP server, do not hold up another server's deliveries."""
    relay_control("/gate")
    started = time.time()
    slow = [lane_sends(f"lane{n}", f"Isolation stalled {n}", "gate-a") for n in range(1, 6)]
    wait(lambda: sum("held" in sessions(f"lane{n}@example.test", started) for n in range(1, 6)) >= 4, "the stalled deliveries", 60, 0.2)
    for n in range(3):
        healthy = wait_submission(lane_sends("steady", f"Isolation steady {n}"), {"relayed"}, 12)
        assert delay(healthy) < 5, healthy
    assert sum(submission(i)["status"] == "sending" for i in slow) == 4, "the stalled deliveries did not go on all the time"
    relay_control("/pass")
    for identifier in slow:
        wait_submission(identifier, {"relayed"})
    print("PASS messages on a healthy server were delivered within 5 seconds of being due while another server was stalled")
    relay_control("/imap/stall")
    try:
        wait_submission(grace_sends("Isolation lookup"), {"relayed"})
        wait(lambda: relay_control("/counts").get("stalled", 0) >= 1, "a lookup that hangs", 30)
        for n in range(3):
            healthy = wait_submission(lane_sends("steady", f"Isolation steady lookup {n}"), {"relayed"}, 12)
            assert delay(healthy) < 5, healthy
    finally:
        relay_control("/imap/resume")
    print("PASS a Sent-copy lookup that hung on its server did not delay deliveries")

def isolation_refused():
    """PRD 0064 R-3 while every delivery slot is taken by two stalled servers."""
    olivia_access(grant="full")
    due = time.time() + 40
    refused = olivia_sends("Isolation refused", 40)["submission"]
    olivia_access()
    relay_control("/gate")
    started = time.time()
    lanes = [1, 2, 3, 4, 6, 7, 8, 9]
    slow = [lane_sends(f"lane{n}", f"Isolation full {n}", "gate-a") for n in lanes]
    wait(lambda: all("held" in sessions(f"lane{n}@example.test", started) for n in lanes), "eight stalled deliveries", 40, 0.2)
    assert time.time() < due, "the message was due before every slot was taken"
    ended = olivia_submission(refused, {"failed"}, 60)
    assert ended["errorCode"] == "SEND_NOT_PERMITTED" and ended["attempts"] == 0 and delay(ended) < 10, ended
    assert all(submission(i)["status"] == "sending" for i in slow), "the slots were not all taken"
    relay_control("/pass")
    for identifier in slow:
        wait_submission(identifier, {"relayed"})
    print("PASS a message whose sender lost access failed within 10 seconds of being due while every delivery slot was stalled")

def isolation_limits():
    """R-4: twelve accounts on three stalled hosts, with two messages each. The first ones wait until as many as may run do, and
    two seconds more for any that may not. Three groups are due five seconds apart, because Mail takes any of the messages
    that are due together. First two accounts of a host of their own, with room left: their second messages come due while
    the first ones wait, and only the limit of one for each account holds them back. Then the five of one host, of which
    four must run at once. Then the five of the other, which take the two places that are left."""
    relay_control("/gate")
    at = int(time.time()) + 40
    sent = []
    for turn in ("a", "b"):
        for n in range(1, 13):
            sent.append(lane_sends(f"lane{n}", f"Isolation limit {n}{turn}", "gate-a" if turn == "a" else "slow6-b", at=at + (turn == "b") + (0 if n > 10 else 5 if n <= 5 else 10)))
    assert time.time() < at, "the messages were not ready in time"
    wait(lambda: sum(e[2] == "held" and e[0] >= at - 1 and e[1].startswith("lane") for e in relay_control("/events")) >= 8, "eight deliveries at once", 100, 0.2)
    time.sleep(2)
    relay_control("/pass")
    for identifier in sent:
        wait_submission(identifier, {"relayed"}, 180)
    log = [e for e in relay_control("/events") if e[0] >= at - 1 and e[1].startswith("lane")]
    host = lambda sender: LANES[sender.split("@")[0]]
    running, peaks = {}, dict(total=0, host=0, account=0)
    for _, sender, event in sorted(log):
        if event == "start":
            running[sender] = running.get(sender, 0) + 1
        elif event == "end":
            running[sender] -= 1
        hosts = {}
        for s, n in running.items():
            hosts[host(s)] = hosts.get(host(s), 0) + n
        peaks = dict(total=max(peaks["total"], sum(running.values())), host=max(peaks["host"], *hosts.values()), account=max(peaks["account"], *running.values()))
    assert peaks == dict(total=8, host=4, account=1), peaks
    # The relay says in which order an account's messages went out: all sessions pass through it, and those of one account
    # never overlap, as just shown. The mail server does not: the store can give messages delivered at the same moment
    # their UIDs in another order, and the time in Postfix's Received line is that of MAIL FROM, in whole seconds, so that the
    # second message can have the first one's time (seen on 2026-12-29).
    order = {}
    for moment, sender, recipients in relay_control("/taken"):
        if moment >= at - 1 and sender.startswith("lane"):
            order.setdefault(sender.split("@")[0], []).append(recipients)
    assert order == {f"lane{n}": [[f"{r}@example.test", "bob@example.test"] for r in ("gate-a", "slow6-b")] for n in range(1, 13)}, order
    arrived = sorted(m[2]["Subject"] for m in server_messages("bob") if m[2]["Subject"].startswith("Isolation limit"))
    assert arrived == sorted(f"Isolation limit {n}{turn}" for n in range(1, 13) for turn in ("a", "b")), arrived
    print("PASS at most 8 deliveries ran at once, 4 per SMTP host and 1 per account, and each account's messages went out in due order")

def isolation_claims_send():
    """R-1 and R-2: the runner takes the claims of the first two away while the relay holds their recipient: the first until
    the runner opens the gate, the second for long enough that the worker's renewal finds the loss."""
    relay_control("/gate")
    save_state(claims=dict(started=time.time(), guard=lane_sends("lane1", "Isolation guard", "gate-a"), lost=lane_sends("lane2", "Isolation lost", "slow40-a"),
               long=lane_sends("lane3", "Isolation long", "slow16-a", "slow16-b")))
    wait(lambda: all("start" in sessions(f"lane{n}@example.test", load_state()["claims"]["started"]) for n in (1, 2, 3)), "the deliveries", 60, 0.2)

def isolation_claims():
    state = load_state()["claims"]
    for name, lane, attempts in (("guard", "lane1", 2), ("lost", "lane2", 2), ("long", "lane3", 1)):
        done = wait_submission(state[name], {"relayed"}, 180)
        assert done["attempts"] == attempts, (name, done)
        assert sessions(f"{lane}@example.test", state["started"]).count("body") == 1, (name, sessions(f"{lane}@example.test", state["started"]))
        assert len(bodies(f"Isolation {name}")) == 1, name
    print("PASS a worker that lost its claim sent no body and changed nothing; a delivery longer than the claim period was sent once")

def isolation_kill_send():
    """The runner kills the worker while the relay holds the first delivery's recipient and the second one's body."""
    relay_control("/gate")
    save_state(killed=dict(started=time.time(), envelope=lane_sends("lane1", "Isolation killed envelope", "gate-a"), body=lane_sends("lane2", "Isolation killed body", "body25-a")))
    wait(lambda: all("held" in sessions(f"lane{n}@example.test", load_state()["killed"]["started"]) for n in (1, 2)), "the deliveries", 60, 0.2)

def isolation_killed():
    relay_control("/pass")
    wait(ready, "Mail")
    state = load_state()["killed"]
    assert wait_submission(state["envelope"], {"relayed"}, 180)["attempts"] == 2
    assert len(bodies("Isolation killed envelope")) == 1
    body = wait_submission(state["body"], {"unknown", "relayed"}, 60)
    assert body["attempts"] == 1 and (body["status"] == "relayed" or body["errorCode"] == "OUTCOME_UNKNOWN"), body
    time.sleep(10)
    assert submission(state["body"])["attempts"] == 1 and len(bodies("Isolation killed body")) <= 1
    print("PASS after a killed worker, a delivery before its body was sent again once and one in its body became unknown and was not repeated")

def accepted(account):
    """The account's credentials are not marked as refused. A routine synchronization shows as "syncing" while it runs."""
    return account_status(account)["status"] in ("connected", "syncing")

def isolation_refused_late():
    """The server refuses the old credentials after new ones were saved: during a delivery, then during a Sent-copy lookup.
    While a login is held only the new credentials are saved: Mail gives a login 60 seconds, and a synchronization may take
    longer. That the server itself then refused the old ones is counted by the relay, not concluded from the time."""
    account = load_state()["grace"]
    # A synchronization of the account can sign in first. Only the login that is waited for counts: SMTP for the delivery,
    # IMAP for the lookup.
    def holding(name, before):
        wait(lambda: relay_control("/counts").get(name, 0) > before.get(name, 0), f"a held login ({name})", 60, 0.2)
    def released(login, name, before):
        relay_control(f"/release/{login}")
        wait(lambda: relay_control("/counts").get(name, 0) > before.get(name, 0), "the server's refusal of the old credentials", 60, 0.2)
    old = account_status(account)["username"]
    counts = relay_control("/counts")
    relay_control(f"/hold/{old}")
    refuse_grace()
    identifier = grace_sends("Isolation refused late")
    holding("heldSmtp", counts)
    if new_login("grace", "fence") == old:
        relay_control(f"/pass/{old}")  # The new credentials are for the same login: only what waits already is held.
    readmit_grace("fence", synchronize=False)
    released(old, "refusedSmtp", counts)
    # Longer than Mail waits after a failure of another kind, so that such a failure shows its reason here.
    done = wait_submission(identifier, {"relayed"}, 180)
    assert done["attempts"] == 2 and accepted(account), (done, account_status(account))
    settled(account)
    sent_copy(identifier, "reconciled", 150)
    old = account_status(account)["username"]
    identifier = grace_sends("Isolation lookup refused late")
    wait_submission(identifier, {"relayed"})
    counts = relay_control("/counts")
    relay_control(f"/hold/{old}")
    refuse_grace()
    holding("heldImap", counts)
    if new_login("grace", "fence2") == old:
        relay_control(f"/pass/{old}")
    readmit_grace("fence2", synchronize=False)
    released(old, "refusedImap", counts)
    time.sleep(8)
    assert accepted(account), account_status(account)
    settled(account)
    print("PASS credentials that were refused after they had been replaced did not mark the account, and the message was sent with the new ones")

def isolation_superseded_send():
    """The relay holds this delivery's login. The credentials stay valid and unchanged throughout."""
    login = account_status(load_state()["grace"])["username"]
    before = relay_control("/counts").get("heldSmtp", 0)
    relay_control(f"/hold/{login}")
    started = time.time()
    save_state(superseded=dict(login=login, started=started, submission=grace_sends("Isolation superseded")))
    wait(lambda: relay_control("/counts").get("heldSmtp", 0) > before and submission(load_state()["superseded"]["submission"])["status"] == "sending",
         "the held login", 20, 0.2)

def isolation_superseded_refuse():
    relay_control(f"/refuse/{load_state()['superseded']['login']}")

def isolation_superseded():
    state = load_state()["superseded"]
    done = wait_submission(state["submission"], {"relayed"}, 90)
    assert done["attempts"] == 2 and sessions("grace@example.test", state["started"]).count("body") == 1, done
    assert len(bodies("Isolation superseded")) == 1 and accepted(load_state()["grace"])
    print("PASS a refusal that a superseded worker was about to record changed neither the account nor the message")

def isolation_renew():
    api("GET", "/accounts")

def isolation_outage_send():
    started = time.time()
    save_state(outage=lane_sends("lane4", "Isolation outage", "body12-a"))
    wait(lambda: "held" in sessions("lane4@example.test", started), "the delivery's body", 60, 0.2)

def isolation_outage():
    done = wait_submission(load_state()["outage"], {"relayed", "unknown"}, 60)
    assert done["status"] == "relayed" and done["attempts"] == 1 and len(bodies("Isolation outage")) == 1, done
    print("PASS a database that did not answer while a body was sent delayed the record and nothing else")

def isolation_envelope():
    """R-5: the runner has limited the steps before the body to 15 seconds."""
    wait(ready, "Mail")
    identifier = lane_sends("lane1", "Isolation envelope", *(f"slow6-{c}" for c in "abcde"))
    ended = wait(lambda: (lambda s: s if s["status"] == "queued" and s["errorCode"] else None)(submission(identifier)), "the end of the attempt", 60)
    assert ended["errorCode"] == "SERVER_TIMEOUT" and ended["attempts"] == 1 and 60 < -delay(ended) <= 120, ended
    assert not bodies("Isolation envelope")
    api("POST", "/submission/cancel", params={"id": identifier})
    print("PASS a server that answers each recipient slowly used up one time limit for all of them, and the attempt was scheduled again")

def largest():
    """R-7: eight messages of the largest size, due at once. Mail has 256 MiB."""
    lanes = {}
    for n in range(8):
        login = f"large{n}@example.test"
        greenmail("POST", "/api/user", dict(email=login, login=login, password="synthetic"))
        lanes[n] = api("POST", "/accounts", dict(displayName=f"Large {n}", email=login, provider="relay2" if n % 2 else "relay", username=login,
                       password="synthetic", sentCopy="server"), expected=201)["id"]
    parts = [os.urandom(13 * 1024 * 1024), os.urandom(12 * 1024 * 1024)]
    at, sent = time.time() + 300, []
    for n, account in lanes.items():
        draft = api("POST", "/drafts", dict(account=account, fields=dict(to=[dict(address=f"sink-{n}@example.test")], subject=f"Large {n}", html="<p>x</p>")), expected=201)
        for name, part in zip(("one.bin", "two.bin"), parts):
            begin = api("POST", "/draft/attachments", dict(name=name, contentType="application/octet-stream", size=len(part)), params={"draft": draft["id"]})["id"]
            for offset in range(0, len(part), 2 * 1024 * 1024):
                api("PUT", "/draft/attachment", dict(data=base64.b64encode(part[offset:offset + 2 * 1024 * 1024]).decode()), params={"id": begin, "offset": offset})
        sent.append(api("POST", "/send", dict(draft=draft["id"], revision=latest_revision(draft["id"]),
                        sendAt=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))), expected=202)["id"])
    assert time.time() < at, "the messages were not ready in time"
    save_state(large=sent, large_due=at)

def largest_due():
    for identifier in load_state()["large"]:
        wait_submission(identifier, {"relayed"}, 600)
    log = [e for e in relay_control("/events") if e[1].startswith("large")]
    assert sum(e[2] == "body" for e in log) == 8, log
    print("PASS eight messages of the largest size, due at once, were each delivered once")

def crash_messages():
    return {m["subject"]: m for m in api("GET", "/messages", params={"view": "all", "account": load_state()["crash"], "limit": 50})["items"]}

def crash_flagged(subject):
    return any(m[2]["Subject"] == subject for m in server_messages("crash", search="FLAGGED"))

def sync_crash_start():
    """The relay holds the login of a synchronization, which the runner then kills."""
    greenmail("POST", "/api/user", dict(email="crash@example.test", login="crash@example.test", password=PASSWORDS["crash"]))
    account = api("POST", "/accounts", dict(displayName="Crash", email="crash@example.test", provider="counted", username="crash@example.test",
                  password=PASSWORDS["crash"], sentCopy="server"), expected=201)["id"]
    save_state(crash=account)
    settled(account)
    smtp_send("bob", message("Sync after a crash", to=("crash",)))
    before = relay_control("/counts").get("heldImap", 0)
    relay_control("/hold/crash@example.test")
    sync(account)
    wait(lambda: relay_control("/counts").get("heldImap", 0) > before, "a held login", 30, 0.2)

def sync_crashed():
    relay_control("/release/crash@example.test")
    wait(ready, "Mail")
    wait(lambda: "Sync after a crash" in crash_messages(), "new mail after a crash", 45)
    wait(lambda: account_status(load_state()["crash"])["status"] == "connected", "a completed sync", 30)
    print("PASS a mailbox whose synchronization was killed received its new mail once the claim had expired")
    api("PUT", "/rules", dict(rules=[dict(id=str(uuid4()), name="Star", conditions=[dict(field="subject", op="contains", value="Sync rule")], actions=dict(star=True))]),
        params={"account": load_state()["crash"]}, headers={"If-Match": '"0"'})
    smtp_send("bob", message("Sync rule kept", to=("crash",)))

def sync_request():
    sync(load_state()["crash"])

def sync_kept():
    wait(lambda: crash_flagged("Sync rule kept"), "the rule", 30)
    settled(load_state()["crash"])
    print("PASS a synchronization that lasts longer than its claim keeps the account")
    smtp_send("bob", message("Sync rule lost", to=("crash",)))

def sync_lost():
    assert not crash_flagged("Sync rule lost"), "a synchronization without its claim changed the mail server"

def sync_taken_over():
    wait(lambda: crash_flagged("Sync rule lost"), "the rule", 60)
    settled(load_state()["crash"])
    print("PASS a synchronization that lost its claim changed neither the mail server nor the account, and the next one finished the work")

def sync_move_start():
    """Without MOVE, a rule's move is a COPY, the deleted flag and EXPUNGE. The relay holds the COPY."""
    account = load_state()["crash"]
    moved = api("POST", "/folders", dict(account=account, name="Moved"))["id"]
    revision = api("GET", "/rules", params={"account": account})["revision"]
    api("PUT", "/rules", dict(rules=[dict(id=str(uuid4()), name="Move", conditions=[dict(field="subject", op="contains", value="Sync move")],
        actions=dict(folder=moved))]), params={"account": account}, headers={"If-Match": f'"{revision}"'})
    settled(account)
    relay_control("/imap/nomove/crash@example.test")
    relay_control("/imap/holdcopy/crash@example.test")
    smtp_send("bob", message("Sync move", to=("crash",)))
    sync(account)
    wait(lambda: relay_control("/counts").get("crash@example.test", {}).get("copies", 0) >= 1, "a held COPY", 45, 0.2)

def sync_move_lost():
    relay_control("/imap/releasecopy/crash@example.test")
    time.sleep(5)
    after = relay_control("/counts")["crash@example.test"]["afterCopy"]
    assert not any(c.startswith(("UID STORE", "STORE", "UID EXPUNGE", "EXPUNGE")) for c in after), after
    assert any(m[2]["Subject"] == "Sync move" for m in server_messages("crash")), "the message left the Inbox"
    print("PASS a synchronization that lost its claim during a COPY sent neither the deleted flag nor EXPUNGE")
    relay_control("/imap/revalidate/crash@example.test")

def sync_move_revalidated():
    """The next pass checks the target for the copy, then finds the Inbox rebuilt when it selects it again."""
    wait(lambda: relay_control("/counts")["crash@example.test"].get("revalidated", 0) >= 1, "a changed UIDVALIDITY", 60)
    time.sleep(3)
    relay_control("/imap/norevalidate/crash@example.test")
    after = relay_control("/counts")["crash@example.test"]["afterRevalidate"]
    assert not any(c.startswith(("UID COPY", "UID STORE", "STORE", "UID EXPUNGE", "EXPUNGE", "UID MOVE")) for c in after), after
    assert any(m[2]["Subject"] == "Sync move" for m in server_messages("crash")), "the message left the Inbox"
    print("PASS a retried move whose Inbox changed its UIDVALIDITY changed nothing on the server")

def sync_move_finished():
    sync(load_state()["crash"])
    wait(lambda: not any(m[2]["Subject"] == "Sync move" for m in server_messages("crash")), "the move", 180)
    copies = [m for m in server_messages("crash", folder="Moved") if m[2]["Subject"] == "Sync move"]
    assert len(copies) == 1, len(copies)
    settled(load_state()["crash"])
    print("PASS the next synchronization completed the move without MOVE and without a second copy")

def sync_twin_start():
    """The target already holds a different message with the same Message-ID when a move is retried."""
    original = message("Sync move twin", to=("crash",), body="Original")
    twin = message("Sync move twin", to=("crash",), body="Unrelated")
    twin.replace_header("Message-ID", original["Message-ID"])
    connection = imap_login("crash")
    try:
        assert connection.append('"Moved"', None, None, twin.as_bytes())[0] == "OK"
    finally:
        connection.logout()
    save_state(lookups=relay_control("/counts")["crash@example.test"]["lookups"])
    smtp_send("bob", original)

def sync_twin_kept():
    wait(lambda: not any(m[2]["Subject"] == "Sync move twin" for m in server_messages("crash")), "the move", 60)
    bodies = sorted(m[2].get_content().strip() for m in server_messages("crash", folder="Moved") if m[2]["Subject"] == "Sync move twin")
    assert bodies == ["Original", "Unrelated"], bodies
    assert relay_control("/counts")["crash@example.test"]["lookups"] > load_state()["lookups"], "the move was not treated as retried"
    settled(load_state()["crash"])
    print("PASS a retried move copied a message whose Message-ID a different message in the target already had, and both remain")

def sync_crowd_start():
    """The target holds more large messages with the Message-ID than a retried move compares."""
    original = message("Sync move crowd", to=("crash",), body="Original")
    connection = imap_login("crash")
    try:
        for n in range(6):
            twin = message("Sync move crowd", to=("crash",), body=f"Unrelated {n}\n" + "x" * (1 << 20))
            twin.replace_header("Message-ID", original["Message-ID"])
            assert connection.append('"Moved"', None, None, twin.as_bytes())[0] == "OK"
    finally:
        connection.logout()
    save_state(lookups=relay_control("/counts")["crash@example.test"]["lookups"])
    smtp_send("bob", original)

def sync_crowd_kept():
    wait(lambda: relay_control("/counts")["crash@example.test"]["lookups"] > load_state()["lookups"], "the retried move", 60)
    settled(load_state()["crash"])
    assert any(m[2]["Subject"] == "Sync move crowd" for m in server_messages("crash")), "the message left the Inbox"
    assert sum(m[2]["Subject"] == "Sync move crowd" for m in server_messages("crash", folder="Moved")) == 6, "a copy was made"
    smtp_send("bob", message("Crowd neighbour"))
    sync(load_state()["account"])
    wait(lambda: api("GET", "/messages", params={"view": "all", "q": "Crowd neighbour"})["items"], "another account's mail", 150)
    print("PASS a retried move with too many candidates to compare neither copied nor removed the message, and other accounts kept synchronizing")

def restarted():
    wait(ready, "Mail")

def replicas_send():
    at = int(time.time()) + 150
    lanes = [f"lane{n}" for n in range(1, 11)]
    save_state(replicas=[lane_sends(lanes[n % 10], f"Replica {n:03d}", at=at) for n in range(200)])
    assert time.time() < at, "the messages were not ready in time"

def replicas_part():
    wait(lambda: sum(s.startswith("Replica ") for s in server_subjects("bob", 'SUBJECT "Replica"') or ()) >= 40, "part of the messages", 240, 0.2)

def replicas_done():
    wait(lambda: len(set(server_subjects("bob", 'SUBJECT "Replica"') or ()) & REPLICAS) >= 200 - 8, "the messages", 240)
    time.sleep(10)
    subjects = wait(lambda: server_subjects("bob", 'SUBJECT "Replica"'), "the delivered messages", 60)
    check_replicas(subjects)
    print(f"PASS two replicas delivered {len(subjects)} of 200 messages, none of them twice, with one replica killed part-way")

REPLICAS = {f"Replica {n:03d}" for n in range(200)}

def check_replicas(subjects):
    """One complete snapshot: at least 192 of the expected messages, and none of them twice."""
    assert len(subjects) == len(set(subjects)), "a message was delivered twice"
    assert len(set(subjects) & REPLICAS) >= 200 - 8, f"only {len(set(subjects) & REPLICAS)} of the messages"

def harness():
    """The harness's own checks, without fixtures: an incomplete or duplicated answer never passes."""
    class Fake:
        def __init__(self, uids, parts):
            self.uids, self.parts = uids, parts
        def select(self, _):
            return "OK", [b"200"]
        def uid(self, command, *_):
            return ("OK", [b" ".join(self.uids)]) if command == "SEARCH" else ("OK", self.parts)
    part = lambda uid, subject: (b"%d (UID %d BODY[HEADER.FIELDS (SUBJECT)] {9}" % (uid, uid), f"Subject: {subject}\r\n\r\n".encode())
    every = [part(n + 1, f"Replica {n:03d}") for n in range(200)]
    uids = [b"%d" % (n + 1) for n in range(200)]
    assert len(subjects_of(Fake(uids, every), "ALL")) == 200
    assert subjects_of(Fake(uids, every[:1]), "ALL") is None, "a partial FETCH counted"
    check_replicas(subjects_of(Fake(uids, every), "ALL"))
    for subjects, why in ((["Replica 000"], "partial"), ([f"Replica {n:03d}" for n in range(200)] + ["Replica 007"], "duplicate")):
        try:
            check_replicas(subjects)
        except AssertionError:
            continue
        raise AssertionError(f"a {why} delivery passed")
    print("PASS the replica check refuses a partial answer and a duplicate delivery")
    # A message that is expunged between UID SEARCH and its FETCH: imaplib answers [None] for it.
    class Expunging:
        def uid(self, command, uid, *_):
            assert command == "FETCH"
            return ("OK", [None]) if uid == b"2" else ("OK", [(b"%s (UID %s FLAGS (\\Seen) BODY[] {22}" % (uid, uid), b"Subject: Kept %s\r\n\r\n" % uid), b")"])
    kept = fetched_messages(Expunging(), [b"1", b"2", b"3"])
    assert [(uid, message["Subject"]) for uid, _, message, _ in kept] == [("1", "Kept 1"), ("3", "Kept 3")], kept
    print("PASS a message that is expunged between the search and its FETCH is left out of the listing of a server folder")
    # A refused FETCH can still carry a message: the server refuses after it sent one.
    class Refusing:
        def __init__(self, *parts):
            self.parts = list(parts)
        def uid(self, *_):
            return "NO", self.parts
    for parts, taken in (((b"not now",), "a missing message"), (((b"1 (UID 1 FLAGS () BODY[] {22}", b"Subject: Refused\r\n\r\n"), b")"), "an answer")):
        try:
            fetched_messages(Refusing(*parts), [b"1"])
        except AssertionError:
            continue
        raise AssertionError(f"a refused FETCH was taken for {taken}")
    print("PASS a refused FETCH stops the test, with a message in its answer and without one")
    # The same for the subjects of a folder. A refused SEARCH or FETCH is not an empty folder.
    class Folder:
        def __init__(self, refused=None, found=b"1"):
            self.refused, self.found = refused, found
        def select(self, _):
            return "NO" if self.refused == "SELECT" else "OK", [b"1"]
        def uid(self, command, *_):
            status = "NO" if self.refused == command else "OK"
            return status, [self.found] if command == "SEARCH" else [(b"1 (UID 1 BODY[HEADER.FIELDS (SUBJECT)] {17}", b"Subject: Kept\r\n\r\n"), b")"]
    assert subjects_in(Folder(), "INBOX") == ["Kept"] and subjects_in(Folder(found=b""), "INBOX") == []
    assert subjects_in(Folder("SELECT"), "INBOX") is None
    for refused, found in (("SEARCH", b""), ("SEARCH", b"1"), ("FETCH", b"1")):
        try:
            listed = subjects_in(Folder(refused, found), "INBOX")
        except AssertionError:
            continue
        raise AssertionError(f"a refused {refused} was taken for {listed}")
    print("PASS a refused SEARCH or FETCH stops the test instead of looking like an empty folder")
    # A flag that changes before the UID SEARCH: its untagged response, bytes, comes before the message in the next FETCH.
    class Flagged:
        def uid(self, command, uid, *_):
            assert command == "FETCH"
            return "OK", [b"1 (FLAGS (\\Flagged))", (b"1 (UID %s FLAGS (\\Flagged) BODY[] {22}" % uid, b"Subject: Flagged\r\n\r\n"), b")"]
    kept = fetched_messages(Flagged(), [b"1"])
    assert [(uid, flags.count("Flagged"), message["Subject"]) for uid, flags, message, _ in kept] == [("1", 1, "Flagged")], kept
    print("PASS a message whose flags changed before the search is listed with its content")
    late_refusals()

def late_refusals():
    """A 403 that arrives after the delegation was over: one request, unless it is a read that asked to be repeated."""
    from unittest import mock
    def asks(method, answers, seconds=6, **more):
        clock, sent = [1000.0], []
        def answer(request, **_):
            sent.append(request.get_method())
            status, code = answers[min(len(sent), len(answers)) - 1]
            clock[0] += seconds
            body = io.BytesIO(json.dumps(dict(code=code)).encode())
            if status == 200:
                body.status = 200
                return body
            raise HTTPError(request.full_url, status, "", {}, body)
        with mock.patch.multiple(sys.modules[__name__], urlopen=answer, token=lambda *_: "delegation", time=mock.Mock(time=lambda: clock[0])), \
             mock.patch.object(ssl, "create_default_context"):
            try:
                api(method, "/accounts", **more)
            except AssertionError:
                return "failed", len(sent)
        return "answered", len(sent)
    denied, good = (403, "ACCESS_DENIED"), (200, "")
    assert asks("POST", [denied, good], body={}) == ("failed", 1), "a request that changes something was sent again"
    assert asks("GET", [denied, good]) == ("failed", 1), "a read that did not ask for it was sent again"
    assert asks("GET", [(403, "SEND_NOT_PERMITTED"), good], repeat=5) == ("failed", 1), "a refusal for another reason was asked again"
    assert asks("GET", [denied, good], seconds=1, repeat=5) == ("failed", 1), "a refusal while the delegation was good was asked again"
    assert asks("GET", [denied, good], repeat=5) == ("answered", 2)
    assert asks("GET", [denied], repeat=5) == ("failed", 6), "a lasting refusal passed"
    assert asks("POST", [good], repeat=5) == ("failed", 0), "a request that changes something may be repeated"
    print("PASS a late refusal is asked again only for a read that is polled, and any other request is sent once")

def withdrawn():
    api("GET", "/accounts", expected=403)
    api("GET", "/accounts", who=other_actor)
    print("PASS withdrawn permission denies requests immediately while other members keep access")

def reinstated():
    account = load_state()["account"]
    assert api("GET", "/accounts")["items"]
    status = settled(account)
    assert status["status"] == "connected"
    print("PASS reinstated permission resumes requests and background synchronization")

def performance():
    """Representative workload against Dovecot (CONDSTORE, SPECIAL-USE, MOVE) with synthetic data."""
    import statistics
    import threading
    def dovecot():
        connection = imaplib.IMAP4_SSL("dovecot", 31993, ssl_context=server_tls())
        connection.login("perf@example.test", "perf-secret")
        return connection
    wait(lambda: (lambda c: c.logout() or True)(dovecot()) if True else None, "Dovecot", 60)
    connection = dovecot()
    listing = answered(connection.list())
    started = time.time()
    body = ("Quarterly planning notes with searchable words like aurora, granite and lantern. " * 12).encode()
    for n in range(10000):
        raw = (f"From: Sender {n % 97} <sender{n % 97}@example.test>\r\nTo: perf@example.test\r\nSubject: Load {n:05d} quarterly\r\n"
               f"Message-ID: <load-{n}@example.test>\r\nDate: {email.utils.format_datetime(email.utils.localtime() - __import__('datetime').timedelta(minutes=n))}\r\n"
               "Content-Type: text/plain; charset=utf-8\r\n\r\n").encode() + body + f" token{n}\r\n".encode()
        answered(connection.append("INBOX", "(\\Seen)" if n % 3 else None, None, raw))
    attachment = os.urandom(200_000)
    has_archive = any(b"\\Archive" in l for l in listing)
    archive_name = next((l.split(b'"/" ')[-1].strip(b'"').decode() for l in listing if b"\\Archive" in l), "INBOX")
    expected_inbox = 10000 if has_archive else 10200
    for n in range(200):
        m = message(f"Attachment {n:03d}", sender="bob", to=("perf",), body="With attachment", attachments=[(f"file{n}.bin", "application/octet-stream", attachment)])
        answered(connection.append(archive_name, None, None, m.as_bytes()))
    connection.logout()
    seeded = time.time() - started
    started = time.time()
    created = api("POST", "/accounts", dict(displayName="Perf Example", email="perf@example.test", provider="dovecot", username="perf@example.test",
                 password="perf-secret"), who=alice_actor, org="org-first", expected=201)
    account = created["id"]
    perf = dict(who=alice_actor, org="org-first")
    def inbox_count():
        f = folder(account, role="inbox", **perf)
        return f and f["cached"]
    while (inbox_count() or 0) < expected_inbox:
        sync(account, **perf)
        time.sleep(2)
        assert time.time() - started < 900, "header synchronization exceeded 15 minutes"
    header_seconds = time.time() - started
    roles = {f["role"] for f in api("GET", "/folders", params={"account": account}, **perf)["items"]}
    def page_times(samples, params):
        times, cursor = [], None
        for _ in range(samples):
            t = time.time()
            result = api("GET", "/messages", params={**params, "limit": 100, **({"cursor": cursor} if cursor else {})}, **perf)
            times.append((time.time() - t) * 1000)
            cursor = result["nextCursor"] or None
        return times
    inbox = folder(account, role="inbox", **perf)
    pages = page_times(60, {"folder": inbox["id"]})
    searches = []
    for q in ("aurora", "Load 09999", "sender42", "lantern granite", "token5555"):
        t = time.time()
        api("GET", "/messages", params={"view": "all", "q": q, "account": account, "limit": 50}, **perf)
        searches.append((time.time() - t) * 1000)
    concurrent, errors = [], []
    def worker(index):
        try:
            for i in range(10):
                t = time.time()
                if i % 2:
                    api("GET", "/messages", params={"view": "all", "q": f"token{index * 100 + i}", "account": account, "limit": 50}, **perf)
                else:
                    api("GET", "/messages", params={"folder": inbox["id"], "limit": 100}, **perf)
                concurrent.append((time.time() - t) * 1000)
        except Exception as error:  # noqa: BLE001 - recorded and asserted below
            errors.append(repr(error))
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads: t.start()
    for t in threads: t.join()
    assert not errors, errors
    body_started = time.time()
    while time.time() - body_started < 120:
        sync(account, **perf)
        time.sleep(5)
    cached_bodies = len(all_pages({"view": "all", "q": "lantern", "account": account}, **perf))
    # CONDSTORE: a flag set by another client arrives as a delta.
    connection = dovecot()
    answered(connection.select("INBOX"))
    found = answered(connection.uid("SEARCH", None, "HEADER Message-ID <load-7@example.test>"))
    answered(connection.uid("STORE", found[0].split()[0], "+FLAGS", "(\\Flagged)"))
    connection.logout()
    settled(account, **perf)
    flagged = [i for i in api("GET", "/messages", params={"view": "flagged", "account": account}, **perf)["items"] if i["subject"] == "Load 00007 quarterly"]
    assert flagged, "flag change from another client was not synchronized"
    assert {"sent", "archive", "trash"} <= roles, roles
    assert folder(account, role="archive", **perf)["name"] == "Saved" and folder(account, role="sent", **perf)["name"] == "Outgoing"
    target = next(i for i in api("GET", "/messages", params={"folder": inbox["id"], "limit": 5}, **perf)["items"])
    api("POST", "/messages/move", dict(ids=[target["id"]], role="archive"), **perf)
    connection = dovecot()
    answered(connection.select("Saved"))
    moved = answered(connection.uid("SEARCH", None, f'HEADER Subject "{target["subject"]}"'))
    connection.logout()
    assert moved[0].split(), "message not moved into the special-use archive"
    settled(account, **perf)
    assert any(i["subject"] == target["subject"] for i in all_pages({"folder": folder(account, role="archive", **perf)["id"]}, **perf))
    # Refill the Inbox to 10,000 messages for the browser scrolling measurement (M2-09).
    connection = dovecot()
    answered(connection.append("INBOX", "(\\Seen)", None, message("Load refill", sender="bob", to=("perf",)).as_bytes()))
    connection.logout()
    settled(account, **perf)
    assert folder(account, role="inbox", **perf)["cached"] == 10000
    def stats(values):
        values = sorted(values)
        return dict(p50=round(statistics.median(values), 1), p95=round(values[int(len(values) * 0.95) - 1], 1), max=round(values[-1], 1))
    result = dict(server="Dovecot 2.4.2", messages=10200, attachments_mb=round(200 * 0.2, 1), seed_seconds=round(seeded, 1),
                  header_sync_seconds=round(header_seconds, 1), headers_per_second=round(expected_inbox / header_seconds), archive_folder=has_archive,
                  page_100_ms=stats(pages), search_ms=[round(s, 1) for s in searches], concurrent_8x10_ms=stats(concurrent),
                  bodies_indexed_after_120s=cached_bodies, special_use_roles=sorted(r for r in roles if r))
    print("MEASURE " + json.dumps(result))
    print("PASS 10,200-message Dovecot mailbox synchronized, paginated and searched; CONDSTORE flag delta, SPECIAL-USE roles and MOVE into the special-use archive verified")

def dovecot_login(user):
    """Dovecot (test-only image) accepts any user name with the fixture password and creates the mailbox on first login."""
    connection = imaplib.IMAP4_SSL("dovecot", 31993, ssl_context=server_tls())
    connection.login(user, "perf-secret")
    return connection

def percentiles(values):
    import statistics
    values = sorted(values)
    return dict(p50=round(statistics.median(values), 1), p95=round(values[max(0, int(len(values) * 0.95) - 1)], 1), max=round(values[-1], 1))

def uid_for_subject(connection, subject):
    """Find a message by exact Subject without SEARCH, which Dovecot answers through its FTS tokenizer."""
    fetched = answered(connection.uid("FETCH", "1:*", "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])"))
    for item in fetched:
        if isinstance(item, tuple) and email.message_from_bytes(item[1])["Subject"] == subject:
            return item[0].split(b"UID ")[1].split()[0]
    raise AssertionError(f"no message with subject {subject}")

def server_keywords(user, subject):
    connection = dovecot_login(user)
    try:
        answered(connection.select("INBOX"))
        fetched = answered(connection.uid("FETCH", uid_for_subject(connection, subject), "(FLAGS)"))
        # System flags and Dovecot's automatic $HasAttachment/$HasNoAttachment keywords are not labels.
        return {f for f in imaplib.ParseFlags(fetched[0]) if not f.startswith((b"\\", b"$"))}
    finally:
        connection.logout()

def labels():
    """M2-07: labels as IMAP keywords against Dovecot, which advertises \\* in PERMANENTFLAGS; hidden on GreenMail, which does not."""
    connection = dovecot_login("labels@example.test")
    answered(connection.select("INBOX"))
    permanent = connection.response("PERMANENTFLAGS")[1]
    assert permanent and b"\\*" in permanent[0], permanent
    for n in range(3):
        answered(connection.append("INBOX", None, None, message(f"Label {n}", to=("labels",)).as_bytes()))
    connection.logout()
    created = api("POST", "/accounts", dict(displayName="Labels Example", email="labels@example.test", provider="dovecot",
                  username="labels@example.test", password="perf-secret"), expected=201)
    account = created["id"]
    assert settled(account)["keywordsSupported"] is True
    inbox = folder(account, role="inbox")
    items = {i["subject"]: i for i in all_pages({"folder": inbox["id"]})}
    assert sorted(items) == ["Label 0", "Label 1", "Label 2"], sorted(items)
    ids = lambda *names: [items[n]["id"] for n in names]
    def server_ids(name):
        return {i["subject"] for i in all_pages({"view": "all", "account": account, "label": name})}
    api("POST", "/messages/flags", dict(ids=ids("Label 0", "Label 1"), addLabel="Project-X"))
    assert server_keywords("labels@example.test", "Label 0") == {b"Project-X"}
    assert server_keywords("labels@example.test", "Label 1") == {b"Project-X"}
    assert server_ids("Project-X") == {"Label 0", "Label 1"}
    print("PASS label stored on Dovecot as an IMAP keyword and listed by the label filter")
    # Another mail client adds a keyword; synchronization brings it into Mail.
    connection = dovecot_login("labels@example.test")
    answered(connection.select("INBOX"))
    answered(connection.uid("STORE", uid_for_subject(connection, "Label 2"), "+FLAGS", "(Followup)"))
    connection.logout()
    settled(account)
    assert server_ids("Followup") == {"Label 2"}
    api("POST", "/messages/flags", dict(ids=ids("Label 0"), removeLabel="Project-X"))
    assert server_keywords("labels@example.test", "Label 0") == set()
    settled(account)
    assert server_ids("Project-X") == {"Label 1"}
    for bad in ("\\Seen", "two words", "(paren)", ""):
        api("POST", "/messages/flags", dict(ids=ids("Label 1"), addLabel=bad), expected=400)
    print("PASS keyword set by another client synchronized; label removal round-tripped; system flags and invalid keywords refused")
    # A server that does not permit custom keywords: Dovecot without the ACL write right omits \* (test-only ACL).
    connection = dovecot_login("nokeywords@example.test")
    answered(connection.append("INBOX", None, None, message("No labels here", to=("nokeywords",)).as_bytes()))
    answered(connection.select("INBOX"))
    permanent = connection.response("PERMANENTFLAGS")[1]
    connection.logout()
    assert permanent[0] and b"\\*" not in permanent[0], permanent
    plain = api("POST", "/accounts", dict(displayName="No Keywords", email="nokeywords@example.test", provider="dovecot",
                username="nokeywords@example.test", password="perf-secret"), expected=201)["id"]
    assert settled(plain)["keywordsSupported"] is False
    assert all_pages({"folder": folder(plain, role="inbox")["id"]})[0]["subject"] == "No labels here"
    print("PASS a Dovecot account whose PERMANENTFLAGS lacks \\* reports labels as unsupported")

def labels_verify():
    connection = dovecot_login("perf@example.test")
    answered(connection.select("INBOX"))
    found = answered(connection.uid("SEARCH", None, "KEYWORD Browser-label"))
    connection.logout()
    assert len(found[0].split()) == 1, found
    print("PASS label added in the browser stored on Dovecot as an IMAP keyword")

def accounts_load():
    """M2-10: many separate actors, each with its own Dovecot account, synchronizing and querying at once."""
    import threading
    per_account = 500
    body = ("Weekly household notes mentioning harbor, meadow and copper. " * 8).encode()
    def seed(n):
        connection = dovecot_login(f"load{n:02d}@example.test")
        for m in range(per_account):
            raw = (f"From: Sender {m % 13} <sender{m % 13}@example.test>\r\nTo: load{n:02d}@example.test\r\nSubject: Account {n:02d} item {m:03d}\r\n"
                   f"Message-ID: <load{n:02d}-{m}@example.test>\r\nDate: {email.utils.format_datetime(email.utils.localtime() - __import__('datetime').timedelta(minutes=m))}\r\n"
                   "Content-Type: text/plain; charset=utf-8\r\n\r\n").encode() + body + f" acct{n:02d}word{m}\r\n".encode()
            answered(connection.append("INBOX", "(\\Seen)" if m % 4 else None, None, raw))
        connection.logout()
    started = time.time()
    threads = [threading.Thread(target=seed, args=(n,)) for n in range(len(LOAD_ACTORS))]
    for t in threads: t.start()
    for t in threads: t.join()
    seeded = time.time() - started
    accounts, errors = {}, []
    def create(n, who):
        try:
            accounts[n] = api("POST", "/accounts", dict(displayName=f"Load {n:02d}", email=f"load{n:02d}@example.test", provider="dovecot",
                              username=f"load{n:02d}@example.test", password="perf-secret"), who=who, org="org-second", expected=201)["id"]
        except Exception as error:  # noqa: BLE001 - recorded and asserted below
            errors.append(repr(error))
    started = time.time()
    threads = [threading.Thread(target=create, args=(n, who)) for n, who in enumerate(LOAD_ACTORS)]
    for t in threads: t.start()
    for t in threads: t.join()
    assert not errors, errors
    created_seconds = time.time() - started
    pending = set(accounts)
    while pending:
        for n in sorted(pending):
            inbox = folder(accounts[n], role="inbox", who=LOAD_ACTORS[n], org="org-second")
            if inbox and inbox["cached"] >= per_account:
                pending.discard(n)
        assert time.time() - started < 900, f"accounts not synchronized within 15 minutes: {sorted(pending)}"
        time.sleep(1)
    synced_seconds = time.time() - started
    # Each actor sees only its own account and its own messages.
    for n, who in enumerate(LOAD_ACTORS):
        mine = api("GET", "/accounts", who=who, org="org-second")["items"]
        assert [a["email"] for a in mine] == [f"load{n:02d}@example.test"], mine
    query = {"view": "all", "q": "Account 01 item 007"}
    assert api("GET", "/messages", params=query, who=LOAD_ACTORS[0], org="org-second")["items"] == []
    assert [i["subject"] for i in api("GET", "/messages", params=query, who=LOAD_ACTORS[1], org="org-second")["items"]] == ["Account 01 item 007"]
    timings = []
    def client(n, who):
        try:
            inbox = folder(accounts[n], role="inbox", who=who, org="org-second")
            for i in range(10):
                t = time.time()
                if i % 2:
                    found = api("GET", "/messages", params={"view": "all", "q": f"Account {n:02d} item {i * 37:03d}", "limit": 50}, who=who, org="org-second")["items"]
                else:
                    found = api("GET", "/messages", params={"folder": inbox["id"], "limit": 100}, who=who, org="org-second")["items"]
                timings.append((time.time() - t) * 1000)
                assert found and all(f["accountId"] == accounts[n] for f in found), (n, i)
        except Exception as error:  # noqa: BLE001 - recorded and asserted below
            errors.append(repr(error))
    threads = [threading.Thread(target=client, args=(n, who)) for n, who in enumerate(LOAD_ACTORS)]
    started = time.time()
    for t in threads: t.start()
    for t in threads: t.join()
    assert not errors, errors
    result = dict(server="Dovecot 2.4.2", actors=len(LOAD_ACTORS), accounts=len(accounts), messages_per_account=per_account,
                  seed_seconds=round(seeded, 1), create_all_seconds=round(created_seconds, 1), all_inboxes_synchronized_seconds=round(synced_seconds, 1),
                  concurrent_requests=len(timings), concurrent_wall_seconds=round(time.time() - started, 1), concurrent_ms=percentiles(timings))
    print("MEASURE " + json.dumps(result))
    print(f"PASS {len(LOAD_ACTORS)} separate actors each connected their own Dovecot account at once, synchronized {per_account} messages each, "
          "saw only their own account and messages, and listed and searched concurrently without errors")

def ui_seed():
    wait(server_ready, "the fixture mail server", 120)
    seed_messages(bulk=30)
    # A second account for the multiple-accounts scenario (M2-01).
    smtp_send("bob", message("Dave only", to=("dave",), body="Only in Dave's mailbox."))
    print("PASS synthetic mailboxes seeded for the browser run")

def ui_verify():
    got = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == "Browser compose"], "browser message delivery")
    assert len(got) == 1
    message = got[0][2]
    html = message.get_body(preferencelist=("html",)).get_content()
    assert "Hello from the browser" in html and ("<strong>in bold</strong>" in html or "<b>in bold</b>" in html), html
    files = list(message.iter_attachments())
    assert files and files[0].get_filename() == "notes.txt" and len(files[0].get_payload(decode=True)) == 300_000
    assert [m for m in server_messages("carol") if m[2]["Subject"] == "Browser compose"]
    reply = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == "Re: Plain hello"], "browser reply")
    assert "Thanks, Bob." in reply[0][2].get_body(preferencelist=("plain",)).get_content() and reply[0][2]["In-Reply-To"]
    assert not [m for m in server_messages("bob") if m[2]["Subject"] == "Undo me"]
    # PRD 0101: the table is a table in HTML and rows of text without it, also in the forwarded copy.
    for subject in ("Browser table", "Fwd: Browser table"):
        sent = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == subject], subject)[0][2]
        page, plain = (sent.get_body(preferencelist=(kind,)).get_content() for kind in ("html", "plain"))
        assert "<table" in page and '<th scope="col"' in page and "text-align: right" in page, page
        assert not any(bad in page for bad in ("remote.example", "javascript", "onclick", "<script", "<img", "Hidden row", "class=")), page
        assert "Item  | 2026\n------|-----\nPaper | 1200\nInk   | 80\n" in plain.replace("\r\n", "\n"), plain
    print("PASS a table arrived as HTML and as readable text, sent and forwarded, with nothing of the hostile markup")
    for subject in ("Browser picture", "Fwd: Browser picture"):
        sent = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == subject], subject)[0][2]
        page, plain = (sent.get_body(preferencelist=(kind,)).get_content() for kind in ("html", "plain"))
        files = [p for p in sent.walk() if p.get_content_maintype() == "image"]
        assert len(files) == 1 and files[0].get_payload(decode=True).startswith(b"\x89PNG"), [p.get_filename() for p in files]
        assert page.count("<img") == 1 and f'src="cid:{files[0]["Content-ID"].strip("<>")}"' in page and "remote.example" not in page, page
        assert "[Picture: Costs by month]" in plain and "as agreed" in plain, plain
    lost = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == "Browser lost answer"], "Browser lost answer")
    assert len(lost) == 1 and not [p for p in lost[0][2].walk() if p.get_content_maintype() == "image"], "a deleted picture is not sent"
    for subject, words in (("Browser deleted pictures", "Written meanwhile"), ("Browser old draft", "Old draft")):
        sent = wait(lambda: [m for m in server_messages("bob") if m[2]["Subject"] == subject], subject)[0][2]
        assert words in sent.get_body(preferencelist=("plain",)).get_content() and not [p for p in sent.walk() if p.get_content_maintype() == "image"], subject
    for user in ("alice", "bob", "carol"):
        joined = wait(lambda: [m for m in server_messages(user) if m[2]["Subject"] == "Browser picture and recipient"], f"picture and recipient, {user}")
        assert len(joined) == 1 and not [p for p in joined[0][2].walk() if p.get_content_maintype() == "image"], user
    assert not [m for m in server_messages("bob") if m[2]["Subject"] in ("Browser two windows", "Browser undo", "Browser keep mine", "Browser keep mine now", "Browser early")]
    print("PASS a picture arrived inline with the text that shows it, sent and forwarded, and is named in the plain text")
    for subject in ("Browser typed recipient", "Browser saved late again"):
        for user in ("bob", "carol"):
            typed = wait(lambda: [m for m in server_messages(user) if m[2]["Subject"] == subject], f"delivery of {subject} to {user}")
            assert len(typed) == 1, (user, subject, len(typed))
    print("PASS browser-composed rich text, Cc and attachment delivered; reply threaded; undone message never delivered")

# ---- PRD 0067: personal blocked senders (settings v1, personal level) ----

BLOCKED = "org.fuzzypeanut.mail.blocked-senders"

def raw_message(subject, senders, to="alice@example.test", body="Hello"):
    """A message with one From field per item of senders, written by hand: EmailMessage allows only one."""
    fields = "".join(f"From: {sender}\r\n" for sender in senders)
    return (f"{fields}To: {to}\r\nSubject: {subject}\r\nMessage-ID: <{uuid4()}@example.test>\r\nDate: {email.utils.formatdate()}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n").encode()

def submit_raw(raw, to):
    """Submit as Bob with an explicit envelope, whatever the From fields say."""
    if PROVIDER == "engine-a":
        # A member may write only the mailbox's own address in From (PRD 0093, 8d-1), and this is mail from other people:
        # it comes in where another server hands it over.
        with smtplib.SMTP("mail", 3025, timeout=30) as smtp:
            smtp.sendmail("fixture@peer.test", [to], raw)
        return
    with smtplib.SMTP_SSL("mail", 3465, context=server_tls(), timeout=30) as smtp:
        smtp.login("bob@example.test", PASSWORDS["bob"])
        smtp.sendmail("bob@example.test", [to], raw)

def reply_from(sender, subject, organizer, uid):
    """An incoming iTIP REPLY whose From and attendee are sender."""
    m = message(subject, sender="bob", to=(organizer.split("@")[0],), body="Calendar reply")
    m.add_alternative(calendar("REPLY", organizer, [sender.split("<")[-1].rstrip(">")], uid=uid, partstat="ACCEPTED"), subtype="calendar", params={"method": "REPLY"})
    m.replace_header("From", sender)
    return m.as_bytes()

def subjects_in(connection, folder):
    """Subjects in a server folder, as a list so that a copy shows twice. None if the folder does not exist."""
    if connection.select(f'"{folder}"')[0] != "OK":
        return None
    found = answered(connection.uid("SEARCH", None, "ALL"))[0]
    if not found:
        return []
    fetched = answered(connection.uid("FETCH", b",".join(found.split()), "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])"))
    return [email.message_from_bytes(part[1], policy=email.policy.default)["Subject"] for part in fetched if isinstance(part, tuple)]

def folder_subjects(user, folder="INBOX"):
    """subjects_in for USER."""
    connection = imap_login(user)
    try:
        return subjects_in(connection, folder)
    finally:
        try:
            connection.logout()
        except (imaplib.IMAP4.error, OSError):
            pass

def on_server(user, subjects, folder="INBOX"):
    return set(subjects) <= set(folder_subjects(user, folder) or ())

def untouched_junk(user):
    """Nothing was moved to Junk; and it was not created either, where the server does not give a mailbox one."""
    return folder_subjects(user, "Junk") is None if greenmail_only("creates-junk") else folder_subjects(user, "Junk") == []

def reply_uids():
    return {i["uid"] for i in api("GET", "/scheduling/replies", params={"limit": 100})["items"]}

def blocking():
    """Settings v1 personal routes, and B-2, B-5 and B-6 on Alice's GreenMail mailbox, which has no Junk folder yet."""
    account = load_state()["account"]
    other = dict(who=other_actor, org="org-first")
    assert api("GET", "/settings/personal") == {"revision": 0, "values": {}}
    assert api("GET", "/settings/effective")["values"][BLOCKED] == []
    for values in ({"org.fuzzypeanut.mail.other": ["x.example"]}, {BLOCKED: "spam.test"}, {BLOCKED: {"value": ["spam.test"], "locked": True}},
                   {BLOCKED: ["com"]}, {BLOCKED: ["spam.test", 7]}, {BLOCKED: [f"s{n}.example" for n in range(10001)]}, {}):
        api("PUT", "/settings/personal", dict(revision=0, requestId=str(uuid4()), values=values), expected=400)
    for body in (dict(revision=0, requestId=str(uuid4()).upper(), values={BLOCKED: []}), dict(revision=-1, requestId=str(uuid4()), values={BLOCKED: []}),
                 dict(revision=0, requestId=str(uuid4()), values={BLOCKED: []}, confirmation="x"), dict(revision=0, values={BLOCKED: []}),
                 dict(revision=0, requestId=str(uuid4()), values={BLOCKED: []}, organization="org-second")):
        api("PUT", "/settings/personal", body, expected=400)
    assert api("GET", "/settings/personal") == {"revision": 0, "values": {}}
    print("PASS personal settings refuse other settings, locks, invalid entries, more than 10,000 entries, a tenant field and malformed writes")

    # B-6: mail that arrived before the block stays where it is.
    submit_raw(raw_message("Before the block", ["Carol Example <carol@example.test>"]), "alice@example.test")
    wait(lambda: find(account, "Before the block") or settled(account) and None, "mail before the block", 120)
    request = str(uuid4())
    first = dict(revision=0, requestId=request, values={BLOCKED: ["SPAM.test.", "carol@example.test", "spam.test"]})
    saved = api("PUT", "/settings/personal", first)
    assert saved == {"revision": 1, "values": {BLOCKED: ["spam.test", "carol@example.test"]}}, saved
    assert api("PUT", "/settings/personal", first) == saved
    assert api("PUT", "/settings/personal", dict(first, values={BLOCKED: ["other.test"]}), expected=409) == {"code": "REQUEST_ID_REUSED"}
    assert api("PUT", "/settings/personal", dict(first, requestId=str(uuid4())), expected=409) == {"code": "STALE_REVISION"}
    assert api("GET", "/settings/personal") == saved
    # The same request ID is another member's own, and the same member has separate settings in another organization.
    olivia = api("PUT", "/settings/personal", dict(revision=0, requestId=request, values={BLOCKED: ["erin@example.test"]}), **other)
    assert olivia == {"revision": 1, "values": {BLOCKED: ["erin@example.test"]}}, olivia
    assert api("GET", "/settings/personal", who=alice_actor, org="org-second") == {"revision": 0, "values": {}}
    assert api("GET", "/settings/effective")["values"][BLOCKED] == [{"value": "spam.test", "source": "personal"},
                                                                    {"value": "carol@example.test", "source": "personal"}]
    print("PASS personal blocked senders are normalized and saved with revision checks; an exact retry gets the stored answer, a changed one is refused,"
          " and request IDs and settings are the member's own in each organization")

    # B-5: Olivia is a full delegate of Alice's mailbox; her list does not move mail there.
    api("POST", "/accounts/grants", dict(granteeId=other_actor, access="full", label="Olivia"), params={"account": account})
    arrivals = [("Blocked domain", ["Spam <offers@mail.spam.test>"]), ("Blocked address", ["Carol Example <CAROL@example.test>"]),
                ("URGENT blocked", ["Spam <x@spam.test>"]), ("Two authors", ["Bob Example <bob@example.test>, Spam <x@spam.test>"]),
                ("Second From", ["Bob Example <bob@example.test>", "Spam <y@spam.test>"]),
                ("URGENT allowed", ["Not spam <x@notspam.test>"]), ("Delegate block", ["Erin Example <erin@example.test>"]),
                ("URGENT author 101", [",\r\n ".join([f"a{n}@notspam.test" for n in range(100)] + ["x@spam.test"])]),
                ("URGENT hundred authors", [",\r\n ".join(f"a{n}@notspam.test" for n in range(101))]),
                # A From address written so that a simple comparison misses it: too long, with white space, with characters after it.
                ("Long local part", [f"Spam <{'l' * 300}@spam.test>"]), ("Space before the domain", ["Spam <x@ spam.test>"]),
                ("Space around the at", ["Carol Example <carol @ example.test>"]), ("Folded address", ["x@\r\n spam.test"]),
                ("Trailing bracket", ["x@spam.test>"]), ("Trailing semicolon", ["Spam <x@spam.test;>"]), ("Square brackets", ["[x@spam.test]"]),
                ("Two ats", ["Spam <x@@spam.test>"]), ("No local part", ["Spam <@spam.test>"]),
                ("Quoted at", ['Fine <"x@spam.test"@notspam.test>'])]
    for subject, senders in arrivals:
        submit_raw(raw_message(subject, senders), "alice@example.test")
    submit_raw(reply_from("Spam <x@spam.test>", "Accepted: blocked planning", "alice@example.test", "blocked-moved@example.test"), "alice@example.test")
    blocked = {"Blocked domain", "Blocked address", "URGENT blocked", "Two authors", "Second From", "Accepted: blocked planning", "URGENT author 101",
               "Long local part", "Space before the domain", "Space around the at", "Folded address", "Trailing bracket", "Trailing semicolon", "Square brackets", "Two ats", "No local part"}
    kept = {"Quoted at", "URGENT allowed", "Delegate block", "Before the block", "URGENT hundred authors"}
    wait(lambda: on_server("alice", blocked | kept), "the messages at the server")
    settled(account)
    settled(account)
    inbox, junk = folder_subjects("alice"), folder_subjects("alice", "Junk")
    assert junk is not None and folder(account, role="junk"), "Junk was not created"
    assert sorted(s for s in junk if s in blocked) == sorted(blocked) and not blocked & set(inbox), (inbox, junk)
    assert kept <= set(inbox) and not kept & set(junk), (inbox, junk)
    flags = {m[2]["Subject"]: m[1] for m in server_messages("alice", "Junk")}
    assert "\\Flagged" not in flags["URGENT blocked"] and "\\Flagged" not in flags["URGENT author 101"], "a rule ran on blocked mail"
    inbox_flags = {m[2]["Subject"]: m[1] for m in server_messages("alice")}
    assert "\\Flagged" in inbox_flags["URGENT allowed"] and "\\Flagged" in inbox_flags["URGENT hundred authors"], "rules stopped for other mail"
    assert not blocked & {i["subject"] for i in all_pages({"view": "inbox"})}
    assert "blocked-moved@example.test" not in reply_uids()
    print("PASS new Inbox mail with any From on the owner's list moved to a newly created Junk before rules, rules ran only on other mail,"
          " a delegate's list did not apply, and a blocked meeting reply did not reach Calendar; so did seven whose From address was too long,"
          " had white space or had characters after it, and not one with the blocked address in a quoted local part")

    # B-6: removing an entry moves nothing back, and later mail from that sender arrives.
    removed = api("PUT", "/settings/personal", dict(revision=saved["revision"], requestId=str(uuid4()), values={BLOCKED: ["spam.test"]}))
    assert removed == {"revision": 2, "values": {BLOCKED: ["spam.test"]}}, removed
    assert api("PUT", "/settings/personal", first) == saved, "an exact retry is answered before the revision is compared"
    submit_raw(raw_message("After the unblock", ["Carol Example <carol@example.test>"]), "alice@example.test")
    wait(lambda: on_server("alice", {"After the unblock"}), "the message at the server")
    settled(account)
    settled(account)
    inbox, junk = folder_subjects("alice"), folder_subjects("alice", "Junk")
    assert "After the unblock" in inbox and "Blocked address" in junk and "Blocked address" not in inbox and "Before the block" in inbox, (inbox, junk)
    print("PASS blocking applied only to mail that arrived afterwards, and removing an entry moved nothing back")

    api("DELETE", "/accounts/access", params={"account": account, "actor": other_actor})
    most = [f"s{n}.example" for n in range(10000)]
    full = api("PUT", "/settings/personal", dict(revision=1, requestId=str(uuid4()), values={BLOCKED: most}), **other)
    assert full["revision"] == 2 and full["values"][BLOCKED] == most
    assert len(api("GET", "/settings/effective", **other)["values"][BLOCKED]) == 10000
    assert api("PUT", "/settings/personal", dict(revision=2, requestId=str(uuid4()), values={BLOCKED: None}), **other) == {"revision": 3, "values": {}}
    assert api("GET", "/settings/effective", **other)["values"][BLOCKED] == []
    print("PASS a member's list holds 10,000 entries, and null clears it")

def sync_stuck():
    """A folder whose bodies the provider never gives: Mail lists it, counts it and reads its headers, and every later SELECT
    is refused. More than one pass's worth of bodies stay pending there for good. Mail must not synchronize the account
    again and again because of them, and they must not keep the bodies of other folders from being downloaded."""
    login, password = "stuck@example.test", "synthetic"
    greenmail("POST", "/api/user", dict(email=login, login=login, password=password))
    connection = imaplib.IMAP4_SSL("mail", 3993, ssl_context=server_tls())
    connection.login(login, password)
    for name in ("Stuck", "Zlast"):
        assert connection.create(name)[0] == "OK"
    for n in range(450):
        answered(connection.append("Stuck", None, None, (f"From: Bob Example <bob@example.test>\r\nTo: {login}\r\nSubject: Stuck {n:03d}\r\n"
                          f"Message-ID: <{uuid4()}@example.test>\r\nDate: {email.utils.formatdate()}\r\n\r\nSynthetic\r\n").encode()))
    connection.logout()
    relay_control("/imap/stuck/" + login)
    account = api("POST", "/accounts", dict(displayName="Stuck", email=login, provider="counted", username=login, password=password), expected=201)["id"]
    wait(lambda: (folder(account, name="Stuck") or {}).get("cached") == 450, "the headers of the folder", 120)
    seen = lambda: (lambda c: (c.get("stuck", 0), c["logins"]))(relay_control("/counts")[login])
    wait(lambda: seen()[0] >= 1, "the first refused SELECT", 60)
    # Mail has learned that the bodies are refused. From here it has nothing new to do for this account.
    time.sleep(3)
    before = seen()
    time.sleep(12)
    refusals, logins = (now - then for now, then in zip(seen(), before))
    print("MEASURE " + json.dumps(dict(phase="sync_stuck", pending_bodies=450, window_seconds=12, refused_selects=refusals, logins=logins)))
    assert refusals <= 2 and logins <= 2, (f"Mail opened the account {logins} times and asked for the refused folder {refusals} times in 12 seconds"
                                           " although no pass could download anything")
    status = account_status(account)
    assert status["status"] == "connected" and not status["syncPending"], status
    print("PASS with more than 400 bodies that the provider never gives, Mail did not synchronize the account again at once: at most two passes in 12 seconds")
    # A message that is older than every stuck one, in another folder: its body is behind them in the order of download.
    old = (f"From: Bob Example <bob@example.test>\r\nTo: {login}\r\nSubject: Behind the stuck folder\r\nMessage-ID: <{uuid4()}@example.test>\r\n"
           "Date: Wed, 01 Jan 2020 10:00:00 +0000\r\n\r\nThe body behind the stuck ones\r\n")
    submit_raw(old, login)
    def downloaded():
        sync(account)
        found = find(account, "Behind the stuck folder")
        return found and "The body behind the stuck ones" in found["preview"]
    wait(downloaded, "the body of a message that is older than the stuck ones", 60, 2)
    assert (folder(account, name="Stuck") or {}).get("cached") == 450
    print("PASS the body of an older message in another folder was downloaded although the 450 newest pending bodies are in a folder that refuses")
    relay_control("/imap/unstuck/" + login)
    remove_account(account)
    greenmail("DELETE", "/api/user/" + login)

def blocking_refused():
    """B-11 and B-12: the provider refuses Junk. Blocked mail stays in the Inbox, hidden, is never passed to Calendar, and moves
    once the provider accepts."""
    greenmail("POST", "/api/user", dict(email="junk@example.test", login="junk@example.test", password=PASSWORDS["junk"]))
    account = api("POST", "/accounts", dict(displayName="Junk", email="junk@example.test", provider="counted", username="junk@example.test",
                  password=PASSWORDS["junk"]), expected=201)["id"]
    save_state(junk=account)
    settled(account)
    relay_control("/imap/refusejunk/junk@example.test")
    submit_raw(raw_message("Refused junk", ["Spam <x@spam.test>"], to="junk@example.test"), "junk@example.test")
    submit_raw(reply_from("Spam <x@spam.test>", "Accepted: pending planning", "junk@example.test", "blocked-pending@example.test"), "junk@example.test")
    submit_raw(reply_from("Bob Example <bob@example.test>", "Accepted: control planning", "junk@example.test", "control-pending@example.test"), "junk@example.test")
    blocked = {"Refused junk", "Accepted: pending planning"}
    wait(lambda: on_server("junk", blocked | {"Accepted: control planning"}), "the messages at the server")
    settled(account)
    # The control reply shows that bodies were cached and replies recorded meanwhile.
    wait(lambda: "control-pending@example.test" in reply_uids() or settled(account) and None, "the control reply", 120)
    settled(account)
    assert relay_control("/counts")["junk@example.test"].get("refused", 0) >= 2, relay_control("/counts")["junk@example.test"]
    assert untouched_junk("junk") and blocked <= set(folder_subjects("junk"))
    assert account_status(account)["status"] == "connected"
    listed = {i["subject"] for i in all_pages({"view": "inbox"})}
    assert "Accepted: control planning" in listed and not blocked & listed, listed
    assert "blocked-pending@example.test" not in reply_uids()
    print("PASS a provider that refused Junk kept blocked mail in its Inbox, hidden and not passed to Calendar, while other mail synchronized")
    relay_control("/imap/acceptjunk/junk@example.test")
    wait(lambda: (lambda inbox, junk: junk is not None and sorted(s for s in junk if s in blocked) == sorted(blocked) and not blocked & set(inbox))(
        folder_subjects("junk"), folder_subjects("junk", "Junk")) or settled(account) and None, "the retried move", 180)
    assert "blocked-pending@example.test" not in reply_uids()
    print("PASS the next synchronization created Junk and moved the blocked mail, once")

def blocking_cut():
    """B-11: the connection is cut after a COPY to Junk reached the server, on a server without MOVE."""
    account = load_state()["junk"]
    relay_control("/imap/nomove/junk@example.test")
    relay_control("/imap/cutcopy/junk@example.test")
    submit_raw(raw_message("Cut junk", ["Spam <x@spam.test>"], to="junk@example.test"), "junk@example.test")
    wait(lambda: on_server("junk", {"Cut junk"}), "the message at the server")
    sync(account)
    wait(lambda: relay_control("/counts")["junk@example.test"].get("cut", 0) >= 1, "a cut COPY", 60, 0.2)
    wait(lambda: "Cut junk" not in folder_subjects("junk") or settled(account, allow_error=True) and None, "the move after the cut", 180)
    assert folder_subjects("junk", "Junk").count("Cut junk") == 1
    settled(account)
    print("PASS a move to Junk whose connection was cut after the COPY finished at the next synchronization, without a second copy")

def junk_counts():
    return relay_control("/counts")["junk@example.test"]

def junk_flagged(subject, folder="INBOX"):
    return any(m[2]["Subject"] == subject for m in server_messages("junk", folder, "FLAGGED"))

def junk_listed():
    return {i["subject"] for i in all_pages({"view": "inbox", "account": load_state()["junk"]})}

def blocking_incomplete():
    """B-11: a COPY to Junk is cut, and the next synchronization can't read the copy in Junk completely. It can't tell
    whether the message was copied, so the message stays pending: not copied again, not removed, not finished."""
    account = load_state()["junk"]
    filed = api("POST", "/folders", dict(account=account, name="Filed"))["id"]
    api("PUT", "/rules", dict(rules=[
        dict(id=str(uuid4()), name="Star", conditions=[dict(field="subject", op="contains", value="urgent")], actions=dict(star=True)),
        dict(id=str(uuid4()), name="File", conditions=[dict(field="subject", op="contains", value="Filed")], actions=dict(folder=filed))]),
        params={"account": account}, headers={"If-Match": '"0"'})
    submit_raw(raw_message("URGENT junk control", ["Bob Example <bob@example.test>"], to="junk@example.test"), "junk@example.test")
    wait(lambda: junk_flagged("URGENT junk control") or settled(account) and None, "the rule on other mail", 120)
    cuts = junk_counts().get("cut", 0)
    relay_control("/imap/shortread/junk@example.test")
    relay_control("/imap/cutcopy/junk@example.test")
    submit_raw(reply_from("Spam <x@spam.test>", "URGENT short read", "junk@example.test", "blocked-short@example.test"), "junk@example.test")
    wait(lambda: on_server("junk", {"URGENT short read"}), "the message at the server")
    sync(account)
    wait(lambda: junk_counts().get("cut", 0) > cuts, "a cut COPY", 60, 0.2)
    wait(lambda: junk_counts().get("short", 0) >= 1 or settled(account, allow_error=True) and None, "an incomplete read of the copy", 180)
    # Two more complete synchronizations: the message is tried again, and nothing ends the attempts.
    settled(account)
    short = junk_counts()["short"]
    settled(account)
    assert junk_counts()["short"] > short, "the unresolved move was not tried again"
    assert folder_subjects("junk").count("URGENT short read") == 1, "the message left the Inbox before its copy was confirmed"
    assert folder_subjects("junk", "Junk").count("URGENT short read") == 1, "a move that could not be confirmed was copied again"
    assert not junk_flagged("URGENT short read") and not junk_flagged("URGENT short read", "Junk"), "a rule ran on blocked mail"
    assert "URGENT short read" not in junk_listed() and "blocked-short@example.test" not in reply_uids()
    print("PASS a move to Junk that was cut after the COPY, and whose copy could not be read completely afterwards, was neither"
          " copied again nor removed; the message stayed hidden and was tried again, without rules or Calendar")

def blocking_regained():
    """The server offers MOVE again while a COPY from a session without it is still unresolved. Mail goes by what it
    recorded for the message, not by this session's capabilities: a MOVE now would put a second copy in Junk."""
    account = load_state()["junk"]
    relay_control("/imap/move/junk@example.test")
    try:
        short = junk_counts()["short"]
        settled(account)
        settled(account)
        assert junk_counts()["short"] > short, "the earlier copy was not looked for once the server offered MOVE"
        assert folder_subjects("junk", "Junk").count("URGENT short read") == 1, "a server that offers MOVE again got a second copy in Junk"
        assert folder_subjects("junk").count("URGENT short read") == 1, "the message left the Inbox before its copy was confirmed"
        assert "URGENT short read" not in junk_listed() and not junk_flagged("URGENT short read")
    finally:
        relay_control("/imap/nomove/junk@example.test")
    print("PASS a server that offered MOVE again while an earlier COPY was unresolved got no second copy in Junk; the message"
          " stayed hidden and pending")

def blocking_completed():
    account = load_state()["junk"]
    relay_control("/imap/fullread/junk@example.test")
    wait(lambda: "URGENT short read" not in folder_subjects("junk") or settled(account) and None, "the move after a complete read", 180)
    assert folder_subjects("junk", "Junk").count("URGENT short read") == 1
    settled(account)
    assert not junk_flagged("URGENT short read", "Junk") and "blocked-short@example.test" not in reply_uids()
    print("PASS once the copy could be read completely, the message left the Inbox, with one copy in Junk and still no rule or Calendar reply")

def marked_deleted():
    return server_subjects("junk", "DELETED") or []

def blocking_untargeted():
    """A server with neither MOVE nor UIDPLUS can only expunge every message marked deleted. Mail does not do that on its
    own: blocked mail waits, a rule's move is left out, and a message another client marked deleted stays."""
    account = load_state()["junk"]
    submit_raw(raw_message("Marked elsewhere", ["Bob Example <bob@example.test>"], to="junk@example.test"), "junk@example.test")
    wait(lambda: on_server("junk", {"Marked elsewhere"}), "the message at the server")
    settled(account)
    connection = imap_login("junk")
    try:
        answered(connection.select("INBOX"))
        data = answered(connection.uid("SEARCH", None, 'SUBJECT "Marked elsewhere"'))
        assert len(data[0].split()) == 1, data
        assert connection.uid("STORE", data[0].split()[0], "+FLAGS", "(\\Deleted)")[0] == "OK"
    finally:
        connection.logout()
    assert "Marked elsewhere" in marked_deleted()
    relay_control("/imap/nouidplus/junk@example.test")  # MOVE is already hidden from this mailbox.
    expunges = junk_counts().get("expunges", 0)
    submit_raw(raw_message("No exact removal", ["Spam <x@spam.test>"], to="junk@example.test"), "junk@example.test")
    submit_raw(raw_message("Filed without removal", ["Bob Example <bob@example.test>"], to="junk@example.test"), "junk@example.test")
    wait(lambda: on_server("junk", {"No exact removal", "Filed without removal"}), "the messages at the server")
    settled(account)
    settled(account)
    assert "Marked elsewhere" in marked_deleted(), "an automatic move expunged a message that another client had marked deleted"
    assert junk_counts().get("expunges", 0) == expunges, "Mail sent EXPUNGE on its own"
    inbox, junk, filed = folder_subjects("junk"), folder_subjects("junk", "Junk"), folder_subjects("junk", "Filed")
    assert inbox.count("No exact removal") == 1 and "No exact removal" not in junk, (inbox, junk)
    assert inbox.count("Filed without removal") == 1 and "Filed without removal" not in filed, (inbox, filed)
    listed = junk_listed()
    assert "No exact removal" not in listed and "Filed without removal" in listed, listed
    print("PASS on a server with neither MOVE nor UIDPLUS, Mail sent no EXPUNGE: a message another client had marked deleted stayed,"
          " blocked mail waited in the Inbox, hidden and uncopied, and a rule's move was left out")

def blocking_targeted():
    account = load_state()["junk"]
    relay_control("/imap/uidplus/junk@example.test")
    wait(lambda: "No exact removal" not in folder_subjects("junk") or settled(account) and None, "the move with UID EXPUNGE", 180)
    assert folder_subjects("junk", "Junk").count("No exact removal") == 1
    settled(account)
    assert "Marked elsewhere" in marked_deleted(), "UID EXPUNGE removed a message that another client had marked deleted"
    assert "Filed without removal" in folder_subjects("junk") and "Filed without removal" not in folder_subjects("junk", "Filed")
    print("PASS once the server offered UID EXPUNGE, the blocked message moved to Junk once, and the message marked deleted was still there")

BACKLOG = [f"Backlog {n:03d}" for n in range(500)]

def backlog_in(folder="INBOX"):
    return sorted(s for s in folder_subjects("junk", folder) if s.startswith("Backlog "))

def blocking_backlog():
    """B-11: 500 blocked messages that the provider refuses to move must not keep the rules from later mail."""
    account = load_state()["junk"]
    relay_control("/imap/refusejunk/junk@example.test")
    refused = junk_counts().get("refused", 0)
    connection = imap_login("junk")
    try:
        for subject in BACKLOG:
            assert connection.append("INBOX", None, None, raw_message(subject, ["Spam <x@spam.test>"], to="junk@example.test"))[0] == "OK"
    finally:
        connection.logout()
    settled(account)
    settled(account)
    assert junk_counts().get("refused", 0) > refused
    submit_raw(raw_message("URGENT after the backlog", ["Bob Example <bob@example.test>"], to="junk@example.test"), "junk@example.test")
    wait(lambda: on_server("junk", {"URGENT after the backlog"}), "the message at the server")
    settled(account)
    settled(account)
    assert junk_flagged("URGENT after the backlog"), "500 blocked messages that could not move kept the rules from later mail"
    assert backlog_in() == BACKLOG and not backlog_in("Junk")
    listed = junk_listed()
    assert "URGENT after the backlog" in listed and not any(s.startswith("Backlog ") for s in listed)
    print("PASS 500 blocked messages whose move to Junk the provider refused stayed in the Inbox, hidden, and a rule still ran on later mail")

def blocking_behind():
    """The runner has made the 500 look like moves whose earlier copy can't be looked for. They must not hold up later blocked mail."""
    account = load_state()["junk"]
    # Any pass that read the 500 before the runner changed them has ended once this one has.
    settled(account)
    relay_control("/imap/acceptjunk/junk@example.test")
    submit_raw(raw_message("Behind the backlog", ["Spam <x@spam.test>"], to="junk@example.test"), "junk@example.test")
    wait(lambda: on_server("junk", {"Behind the backlog"}), "the message at the server")
    wait(lambda: "Behind the backlog" not in folder_subjects("junk") or settled(account) and None, "the move behind the backlog", 120)
    assert folder_subjects("junk", "Junk").count("Behind the backlog") == 1
    settled(account)
    assert backlog_in() == BACKLOG and not backlog_in("Junk"), "an unresolved move was copied or removed"
    print("PASS 500 blocked messages whose earlier move could not be resolved stayed in the Inbox, uncopied, and later blocked mail still moved to Junk")

def blocking_drained():
    account = load_state()["junk"]
    wait(lambda: not backlog_in() or settled(account) and None, "the 500 moves", 300)
    assert backlog_in("Junk") == BACKLOG, "a blocked message was lost or copied twice"
    settled(account)
    assert "Marked elsewhere" in marked_deleted()
    print("PASS once the moves could be resolved, all 500 blocked messages reached Junk, each once")

def blocking_lost_send():
    submit_raw(raw_message("Blocked claim lost", ["Spam <x@spam.test>"], to="crash@example.test"), "crash@example.test")
    wait(lambda: on_server("crash", {"Blocked claim lost"}), "the message at the server")

def blocking_lost():
    assert untouched_junk("crash"), "a synchronization without its claim created Junk, or moved mail there"
    assert "Blocked claim lost" in folder_subjects("crash"), "a synchronization without its claim moved blocked mail"

def blocking_taken_over():
    wait(lambda: (folder_subjects("crash", "Junk") or []).count("Blocked claim lost") == 1, "the move to Junk", 90)
    assert "Blocked claim lost" not in folder_subjects("crash")
    settled(load_state()["crash"])
    print("PASS a synchronization that lost its claim neither created Junk nor moved blocked mail, and the next one did")

def append_load(mailbox, subject, count=500, blocked=()):
    """New Inbox mail for a Dovecot mailbox of the load fixture; the first messages are from the `blocked` addresses."""
    connection = dovecot_login(mailbox)
    for m in range(count):
        sender = blocked[m] if m < len(blocked) else f"sender{m % 13}@example.test"
        answered(connection.append("INBOX", None, None, (f"From: Sender {m % 13} <{sender}>\r\nTo: {mailbox}\r\n"
            f"Subject: {subject} {m:03d}\r\nMessage-ID: <{uuid4()}@example.test>\r\n\r\nSynthetic\r\n").encode()))
    connection.logout()

def unsynchronized_load(account, mailbox, subject, who, inbox, blocked=(), junk=None, org="org-second"):  # noqa: PLR0913
    """Append 500 new messages that no synchronization has seen, for a timed one to take in. The counts of the Inbox and
    of Junk in Mail before them. Mail synchronizes every account each minute by itself. If that happens while the messages
    are appended it takes some of them in: the timed synchronization would have less to do than it is timed for, and a
    count that starts from what Mail has after the append would never be reached. Such a load is synchronized to its end
    and replaced by a new one."""
    for attempt in range(5):
        settled(account, who=who, org=org)
        before, before_junk = inbox(), junk() if junk else 0
        append_load(mailbox, f"{subject} load {attempt}" if attempt else subject, blocked=blocked)
        status = account_status(account, who=who, org=org)
        if not status["syncPending"] and status["status"] != "syncing" and inbox() == before:
            return before, before_junk
        print(f"NOTE Mail synchronized {mailbox} by itself while its load was appended, so the load is replaced (attempt {attempt + 1})", flush=True)
        settled(account, who=who, org=org)
        if junk:
            # Blocked senders of the replaced load reach Junk before the next count of it.
            wait(lambda: inbox() + junk() == before + before_junk + 500, "the replaced load in the Inbox and in Junk")
    raise AssertionError(f"Mail synchronized {mailbox} by itself during each of five loads")

def timed_sync(account, done, who, org="org-second"):
    """Ask for a synchronization and wait until none is pending and `done()` holds. Seconds from the request."""
    started = time.time()
    sync(account, who=who, org=org)
    while True:
        status = account_status(account, who=who, org=org)
        if not status["syncPending"] and status["status"] != "syncing" and done():
            return time.time() - started
        assert time.time() - started < 300, "the synchronization took more than five minutes"
        time.sleep(0.05)

def sync_followup():
    """A synchronization that ends with more to do continues at once. 500 new messages are more than the bodies of one
    pass (400), so a second pass is needed; the scheduler otherwise looks for work every five seconds. And a request made
    while a pass runs is served when it ends."""
    import statistics
    org, who, mailbox = "org-second", LOAD_ACTORS[2], "load02@example.test"
    account = api("GET", "/accounts", who=who, org=org)["items"][0]["id"]
    inbox = lambda: folder(account, role="inbox", who=who, org=org)["cached"]
    seconds = []
    for round_ in range(3):
        before, _ = unsynchronized_load(account, mailbox, f"Follow-up {round_}", who, inbox)
        started = time.time()
        sync(account, who=who, org=org)
        # A second request while the first pass runs.
        time.sleep(0.1)
        timed_sync(account, lambda: inbox() >= before + 500, who)
        seconds.append(time.time() - started)
    print("MEASURE " + json.dumps(dict(phase="sync_followup", new_messages=500, seconds=[round(s, 2) for s in seconds])))
    # Without the follow-up every round takes more than five seconds. The median leaves room for one round that shares the
    # four synchronization slots with the other load accounts' periodic passes.
    assert statistics.median(seconds) < 4.0, (f"synchronizing 500 new messages took {[round(s, 2) for s in seconds]} s: the pass that follows a pass"
                                              " with more to do waited for the scheduler's five-second tick")
    print("PASS a synchronization with more to do than one pass, asked for twice, went on at once: 500 new messages were complete within"
          " the scheduler's five-second tick")

def blocking_load():
    """B-13: with 10,000 server, 10,000 organization and 1,000 personal entries, checking 500 new messages adds less than a
    second to a synchronization (Dovecot). The same mailbox synchronizes 500 new messages with all three lists set and
    with none, in turn. Three of the 500 are from senders on one list each: with the lists they end in Junk, which shows
    that the timed synchronization really checked every level. (The check itself is timed by a unit test in
    src/blocking.rs.)"""
    import statistics
    org, who, mailbox = "org-second", LOAD_ACTORS[0], "load00@example.test"
    admin = dict(org=org)
    account = api("GET", "/accounts", who=who, org=org)["items"][0]["id"]
    caught = ["caught@serverlist.example", "caught@organizationlist.example", "caught@personallist.example"]
    entries = lambda level, count, last: [f"{level}{n}.blocked.example" for n in range(count - 1)] + [last]
    def lists(on):
        change(SERVER, {BLOCKED: entries("server", 10000, caught[0]) if on else None})
        change(ORGANIZATION, {BLOCKED: entries("organization", 10000, caught[1]) if on else None, DOMAINS: ["example.test"]}, **admin)
        change("/settings/personal", {BLOCKED: entries("personal", 1000, caught[2]) if on else None}, who=who, org=org)
        found = effective(BLOCKED, who=who, org=org)
        assert [sum(1 for entry in found if entry["source"] == level) for level in ("server", "organization", "personal")] == \
            ([10000, 10000, 1000] if on else [0, 0, 0]), len(found)
    cached = lambda role: (folder(account, role=role, who=who, org=org) or {"cached": 0})["cached"]
    def timed(round_, on):
        lists(on)
        inbox, junk = unsynchronized_load(account, mailbox, f"Blocking load {round_} {'with' if on else 'without'}", who,
                                          lambda: cached("inbox"), blocked=caught, junk=lambda: cached("junk"))
        moved = len(caught) if on else 0
        seconds = timed_sync(account, lambda: cached("inbox") >= inbox + 500 - moved, who)
        assert cached("inbox") == inbox + 500 - moved, (on, cached("inbox"), inbox)
        if on:
            wait(lambda: cached("junk") == junk + moved, "the three blocked messages in Junk")
        else:
            assert cached("junk") == junk
        return seconds
    timings = {True: [], False: []}
    for round_ in range(5):
        for on in (False, True):
            timings[on].append(timed(round_, on))
    lists(False)
    change(ORGANIZATION, {DOMAINS: None}, **admin)
    added = statistics.median(timings[True]) - statistics.median(timings[False])
    print("MEASURE " + json.dumps(dict(phase="blocking_load", server_entries=10000, organization_entries=10000, personal_entries=1000, new_messages=500,
                                       with_lists_seconds=[round(t, 2) for t in timings[True]], without_lists_seconds=[round(t, 2) for t in timings[False]],
                                       added_median_seconds=round(added, 2))))
    assert added < 1.0, f"10,000 server, 10,000 organization and 1,000 personal entries added {added:.2f} s to synchronizing 500 messages"
    print("PASS 10,000 server, 10,000 organization and 1,000 personal blocked senders added less than one second to synchronizing 500 new"
          " messages, and a sender on each list was moved to Junk in the timed synchronization")

# ---- PRD 0067: the server and organization levels, and diagnosis (settings v1) ----
SERVER, ORGANIZATION = "/settings/server", "/settings/organization"
DOMAINS, RETENTION, NOTIFY = (f"org.fuzzypeanut.mail.{name}" for name in ("domains", "retention-days", "notifications"))
SIGNATURES, TEMPLATES = "org.fuzzypeanut.mail.signatures", "org.fuzzypeanut.mail.templates"
UNSET = {"revision": 0, "values": {}}
HOME = "home@private.test"
olivia, second = dict(who=other_actor), dict(org="org-second")

# How the administrative Gateway asks for the server's values beside an organization's.
INHERIT = {"X-FP-Include-Inherited": "server"}

def change(path, values, expected=200, **who):
    """Write to a settings level at its current revision, under a new request ID."""
    revision = api("GET", path, **who)["revision"]
    return api("PUT", path, dict(revision=revision, requestId=str(uuid4()), values=values), expected=expected, **who)

def effective(setting, **who):
    return api("GET", "/settings/effective", **who)["values"][setting]

def diagnosis_of(member):
    return f"/settings/diagnosis/{member}"

def levels_refused():
    """Before anyone has a settings permission: being a member of Mail opens none of the three."""
    for who in ({}, olivia, second):
        for path in (SERVER, ORGANIZATION, diagnosis_of(other_actor), diagnosis_of(alice_actor)):
            assert api("GET", path, expected=403, **who)["code"] == "ACCESS_DENIED"
        for member in (other_actor, alice_actor):
            asked = dict(mailbox="alice@example.test", sender="a@spam.test")
            assert api("POST", diagnosis_of(member) + f"/test/{BLOCKED}", dict(inputs=asked), expected=403, **who)["code"] == "ACCESS_DENIED"
        for path in (SERVER, ORGANIZATION):
            api("PUT", path, dict(revision=0, requestId=str(uuid4()), values={BLOCKED: ["refused.test"]}), expected=403, **who)
    assert api("GET", "/settings/personal")["values"] == {BLOCKED: ["spam.test"]}
    # PRD 0093 E-11: connecting Mail's client to a hosted mailbox is an administrator's request. A member of Mail is
    # refused before the body is read, whatever it holds.
    for who in ({}, olivia, second):
        for asked in (dict(mailbox=str(uuid4())), dict(mailbox="none"), {}):
            assert api("POST", "/accounts/hosted", asked, expected=403, **who)["code"] == "ACCESS_DENIED"
    print("PASS PRD 0093 E-11: without the permission to manage the organization's hosting, a member of Mail connects no hosted mailbox")
    print("PASS without a settings permission a member of Mail reads and writes neither the server's nor the organization's settings"
          " and diagnoses nobody, while their own settings stay available")

def levels_single():
    """Platform PRD 0066 S-5: the permission for the server alone, and that for a diagnosis alone, open nothing else. (The
    organization's alone is Olivia's in `levels`.) No write is stored: one with an old revision shows that it was permitted."""
    change = lambda: dict(revision=5, requestId=str(uuid4()), values={BLOCKED: ["single.test"]})
    asked = dict(inputs=dict(mailbox="nobody@example.test", sender="a@single.test"))
    def refused(paths, member, **who):
        for path in paths:
            assert api("GET", path, expected=403, **who)["code"] == "ACCESS_DENIED", path
        for path in {SERVER, ORGANIZATION} & set(paths):
            assert api("PUT", path, change(), expected=403, **who)["code"] == "ACCESS_DENIED", path
        if diagnosis_of(member) in paths:
            assert api("POST", diagnosis_of(member) + f"/test/{BLOCKED}", asked, expected=403, **who)["code"] == "ACCESS_DENIED"
    assert api("GET", SERVER) == UNSET
    assert api("PUT", SERVER, change(), expected=409) == {"code": "STALE_REVISION"}
    for member in (alice_actor, other_actor):
        refused([ORGANIZATION, diagnosis_of(member)], member)
    print("PASS platform PRD 0066 S-5: with only the server's settings permission, a member reads and writes the server's settings, not the"
          " organization's, and diagnoses nobody")
    assert set(api("GET", diagnosis_of(alice_actor), **olivia)["values"]) == {setting["id"] for setting in declared()}
    assert "result" in api("POST", diagnosis_of(alice_actor) + f"/test/{BLOCKED}", dict(inputs=dict(asked["inputs"], mailbox="alice@example.test")), **olivia)
    refused([SERVER, ORGANIZATION], other_actor, **olivia)
    assert api("GET", SERVER) == UNSET
    print("PASS platform PRD 0066 S-5: with only the diagnosis permission, a member views another member's settings and checks a sender, and"
          " reads and writes neither the server's nor the organization's settings")

def levels():
    """The server and organization routes: who may use them, what they accept, revisions, retries, and that each
    organization's settings are its own."""
    for path in (SERVER, ORGANIZATION):
        assert api("GET", path) == UNSET, "a refused write was stored"
    assert api("GET", ORGANIZATION, headers=INHERIT) == dict(UNSET, inherited={})
    assert api("GET", ORGANIZATION, **second) == UNSET
    # Olivia manages her organization, not the server, and may not diagnose.
    assert api("GET", ORGANIZATION, **olivia) == UNSET
    # PRD 0093 E-11: with the permission, and no engine selected (the default): Mail hosts no mail, says the same for
    # every mailbox, and no account appears. A request it can not read is refused as one.
    held = [sorted(item["id"] for item in api("GET", "/accounts", **who)["items"]) for who in ({}, olivia, second)]
    for who in ({}, olivia, second):
        for _ in range(2):
            assert api("POST", "/accounts/hosted", dict(mailbox=str(uuid4())), expected=404, **who)["code"] == "HOSTING_NOT_ENABLED"
        for asked in (dict(mailbox="none"), dict(mailbox=str(uuid4()), member=alice_actor), {}):
            assert api("POST", "/accounts/hosted", asked, expected=400, **who)["code"] == "INVALID_REQUEST"
    assert held == [sorted(item["id"] for item in api("GET", "/accounts", **who)["items"]) for who in ({}, olivia, second)]
    print("PASS PRD 0093 E-11: an administrator who asks to connect a hosted mailbox is told that Mail hosts none, with no engine selected,"
          " and no account is made")
    api("GET", SERVER, expected=403, **olivia)
    api("PUT", SERVER, dict(revision=0, requestId=str(uuid4()), values={BLOCKED: []}), expected=403, **olivia)
    api("GET", diagnosis_of(alice_actor), expected=403, **olivia)
    # Alice holds the server permission in org-second as well. It counts only in the administrative organization.
    api("GET", SERVER, expected=403, **second)
    api("PUT", SERVER, dict(revision=0, requestId=str(uuid4()), values={BLOCKED: []}), expected=403, **second)
    assert api("GET", SERVER) == UNSET
    print("PASS each settings permission opens only its own level: the organization's without the server's, and the server's only"
          " from the administrative organization")

    # Platform PRD 0066, settings v1: the three permissions count only on a delegation of the administrative Gateway.
    # Alice holds all three here. Through the workspace Gateway, as the same member on the same route, she is refused
    # everything they open, and what needs none of them is hers through either Gateway.
    workspace = dict(gateway=WORKSPACE_GATEWAY)
    for path in (SERVER, ORGANIZATION, diagnosis_of(other_actor), diagnosis_of(alice_actor)):
        assert api("GET", path, expected=403, **workspace)["code"] == "ACCESS_DENIED"
    for path in (SERVER, ORGANIZATION):
        refused = dict(revision=0, requestId=str(uuid4()), values={BLOCKED: ["workspace.test"]})
        assert api("PUT", path, refused, expected=403, **workspace)["code"] == "ACCESS_DENIED"
        assert api("GET", path) == UNSET, "a write through the workspace Gateway was stored"
    asked = dict(mailbox="alice@example.test", sender="a@spam.test")
    assert api("POST", diagnosis_of(alice_actor) + f"/test/{BLOCKED}", dict(inputs=asked), expected=403, **workspace)["code"] == "ACCESS_DENIED"
    for hosted in ("/accounts/hosted", "/accounts/hosted/disable", "/accounts/hosted/restore", "/accounts/hosted/revoke"):
        assert api("POST", hosted, dict(mailbox=str(uuid4())), expected=403, **workspace)["code"] == "ACCESS_DENIED"
    # (That the administrative Gateway's delegation opens a diagnosis and the check is shown by levels_diagnosis and
    # levels_lookup, which count their audit records.)
    for path in ("/settings/personal", "/settings/effective", "/settings/viewed"):
        assert api("GET", path, **workspace) == api("GET", path, gateway=ADMINISTRATIVE_GATEWAY)
    print("PASS the server's and the organization's settings, a diagnosis, the check of a sender and the four routes for a hosted mailbox are refused to their own"
          " administrator through the workspace Gateway and nothing is stored; the member's own settings answer through either")

    for path in (SERVER, ORGANIZATION):
        for values in ({"org.fuzzypeanut.mail.other": True}, {SIGNATURES: []}, {"org.fuzzypeanut.mail.default-account": "x"}, {BLOCKED: "spam.test"},
                       {BLOCKED: {"value": ["spam.test"], "locked": True}}, {BLOCKED: ["com"]}, {DOMAINS: ["a@example.test"]},
                       {DOMAINS: [f"d{n}.example" for n in range(10001)]}, {RETENTION: 30}, {RETENTION: {"min": 7}}, {RETENTION: {"min": 7, "max": 30}},
                       {RETENTION: {"max": 6}}, {RETENTION: {"max": 30.5}}, {RETENTION: {"byResource": {"x": 30}}}, {NOTIFY: True},
                       {NOTIFY: {"locked": True}}, {NOTIFY: {"value": 1}}, {BLOCKED: [], NOTIFY: True}, {}):
            api("PUT", path, dict(revision=0, requestId=str(uuid4()), values=values), expected=400)
        for body in (dict(revision=0, requestId=str(uuid4()).upper(), values={BLOCKED: []}), dict(revision=-1, requestId=str(uuid4()), values={BLOCKED: []}),
                     dict(revision=0, requestId=str(uuid4()), values={BLOCKED: []}, confirmation="x"), dict(revision=0, values={BLOCKED: []}),
                     dict(revision=0, requestId=str(uuid4()), values={BLOCKED: []}, organization="org-second")):
            api("PUT", path, body, expected=400)
        assert api("GET", path) == UNSET
    print("PASS the server and organization levels refuse unknown and personal settings, values of the wrong shape for their rule, a minimum,"
          " more than 10,000 entries, a confirmation, a tenant field and malformed writes, and a partly valid write changes nothing")

    request = str(uuid4())
    first = dict(revision=0, requestId=request, values={BLOCKED: ["ServerBlock.TEST.", "serverblock.test", "both.test"]})
    saved = api("PUT", SERVER, first)
    assert saved == {"revision": 1, "values": {BLOCKED: ["serverblock.test", "both.test"]}}, saved
    assert api("PUT", SERVER, first) == saved
    assert api("PUT", SERVER, dict(first, values={BLOCKED: ["other.test"]}), expected=409) == {"code": "REQUEST_ID_REUSED"}
    assert api("PUT", SERVER, dict(first, requestId=str(uuid4())), expected=409) == {"code": "STALE_REVISION"}
    assert api("GET", SERVER) == saved
    # Olivia may not read the server level. The server's values that affect her organization are shown to her when the
    # Gateway asks for them, only on the read and only with the organization's permission on the administrative Gateway.
    assert api("GET", ORGANIZATION, headers=INHERIT, **olivia) == dict(UNSET, inherited=saved["values"])
    for other_value in ("", "organization", "Server"):
        assert api("GET", ORGANIZATION, headers={"X-FP-Include-Inherited": other_value}, **olivia) == UNSET
    api("GET", SERVER, expected=403, headers=INHERIT, **olivia)
    assert api("GET", ORGANIZATION, expected=403, headers=INHERIT, **workspace)["code"] == "ACCESS_DENIED"
    # The same request ID is a different request on another route and in another organization.
    own = api("PUT", ORGANIZATION, dict(revision=0, requestId=request, values={BLOCKED: ["orgblock.test", "both.test"]}), headers=INHERIT)
    assert own == {"revision": 1, "values": {BLOCKED: ["orgblock.test", "both.test"]}}, own
    other = api("PUT", ORGANIZATION, dict(revision=0, requestId=request, values={BLOCKED: ["second.test"], DOMAINS: ["example.test", "private.test"]}), **second)
    assert other == {"revision": 1, "values": {BLOCKED: ["second.test"], DOMAINS: ["example.test", "private.test"]}}, other
    assert api("PUT", ORGANIZATION, dict(revision=0, requestId=request, values={BLOCKED: ["orgblock.test", "both.test"]})) == own
    assert api("GET", ORGANIZATION) == own and api("GET", ORGANIZATION, **olivia) == own and api("GET", ORGANIZATION, **second) == other
    assert api("GET", SERVER) == saved
    # B-4: org-first has set no mail domain, so neither list has an effect there, whatever another organization calls its own.
    assert effective(BLOCKED) == [{"value": "spam.test", "source": "personal"}] and effective(DOMAINS) == []
    save_state(levels_replay=first, levels_saved=saved)
    print("PASS server and organization settings are saved with revision checks; an exact retry gets the stored answer and a changed one is refused;"
          " request IDs are scoped by route and organization; one organization's settings are not another's; without a mail domain the lists have no effect")

def subjects_at(address, password, folder="INBOX"):
    """folder_subjects for a mailbox outside example.test."""
    connection = imaplib.IMAP4_SSL("mail", 3993, ssl_context=server_tls())
    connection.login(address, password)
    try:
        return subjects_in(connection, folder)
    finally:
        try:
            connection.logout()
        except (imaplib.IMAP4.error, OSError):
            pass

def levels_blocking():
    """B-2, B-3 and B-4 with all three levels: one member with a mailbox in the organization's mail domain and a private one."""
    account = load_state()["account"]
    greenmail("POST", "/api/user", dict(email=HOME, login=HOME, password="home-secret"))
    home = api("POST", "/accounts", dict(displayName="Alice at home", email=HOME, provider="fixture", username=HOME, password="home-secret"), expected=201)["id"]
    save_state(home=home)
    settled(home)
    submit_raw(raw_message("No domain yet", ["Server <a@serverblock.test>"]), "alice@example.test")
    wait(lambda: on_server("alice", {"No domain yet"}), "the message at the server")
    settled(account)
    settled(account)
    assert "No domain yet" in folder_subjects("alice") and "No domain yet" not in folder_subjects("alice", "Junk")
    print("PASS without a mail domain the server's blocked senders moved nothing")

    named = change(ORGANIZATION, {DOMAINS: ["Example.TEST"]}, **olivia)
    assert named == {"revision": 2, "values": {BLOCKED: ["orgblock.test", "both.test"], DOMAINS: ["example.test"]}}, named
    every = [{"value": "serverblock.test", "source": "server"}, {"value": "both.test", "source": "server"},
             {"value": "orgblock.test", "source": "organization"}, {"value": "spam.test", "source": "personal"}]
    assert effective(BLOCKED) == every and effective(DOMAINS) == [{"value": "example.test", "source": "organization"}]
    # B-3: a member takes nothing out of a level above, and an organization administrator nothing out of the server's.
    mine = api("GET", "/settings/personal")
    emptied = api("PUT", "/settings/personal", dict(revision=mine["revision"], requestId=str(uuid4()), values={BLOCKED: []}))
    assert effective(BLOCKED) == every[:3]
    api("PUT", "/settings/personal", dict(revision=emptied["revision"], requestId=str(uuid4()), values={BLOCKED: ["spam.test"]}))
    change(ORGANIZATION, {BLOCKED: ["orgblock.test"]}, **olivia)
    assert effective(BLOCKED) == every and api("GET", SERVER) == load_state()["levels_saved"]
    api("PUT", SERVER, dict(revision=1, requestId=str(uuid4()), values={BLOCKED: []}), expected=403, **olivia)
    print("PASS the lists of all levels add together, each entry with its highest source; neither the member nor the organization"
          " administrator removed an entry of a level above")

    arrivals = [("Server level", ["Server <a@serverblock.test>"]), ("Organization level", ["Organization <b@mail.orgblock.test>"]),
                ("Both levels", ["Both <c@both.test>"]), ("Personal level", ["Spam <x@spam.test>"]),
                ("All levels", ["Server <a@serverblock.test>, Organization <b@orgblock.test>, Spam <x@spam.test>"]),
                ("Two From", ["Bob Example <bob@example.test>", "Server <a@serverblock.test>"]),
                ("Other organization", ["Second <d@second.test>"]), ("No level", ["Fine <e@fine.test>"])]
    for place, address in (("domain", "alice@example.test"), ("private", HOME)):
        for subject, senders in arrivals:
            submit_raw(raw_message(f"{subject} ({place})", senders, to=address), address)
    subjects = lambda place, names: {f"{name} ({place})" for name in names}
    # A synchronization may already have moved some of them.
    wait(lambda: subjects("domain", [a[0] for a in arrivals]) <= set(folder_subjects("alice")) | set(folder_subjects("alice", "Junk") or ()),
         "the messages in the domain mailbox")
    wait(lambda: subjects("private", [a[0] for a in arrivals]) <= set(subjects_at(HOME, "home-secret")) | set(subjects_at(HOME, "home-secret", "Junk") or ()),
         "the messages in the private mailbox")
    for mailbox in (account, home):
        settled(mailbox)
        settled(mailbox)
    inbox, junk = set(folder_subjects("alice")), set(folder_subjects("alice", "Junk"))
    moved = subjects("domain", ["Server level", "Organization level", "Both levels", "Personal level", "All levels", "Two From"])
    kept = subjects("domain", ["Other organization", "No level"]) | {"No domain yet"}
    assert moved <= junk and not moved & inbox and kept <= inbox and not kept & junk, (inbox, junk)
    private_junk = subjects_at(HOME, "home-secret", "Junk")
    assert private_junk is not None, "Junk was not created in the private mailbox"
    inbox, junk = set(subjects_at(HOME, "home-secret")), set(private_junk)
    moved = subjects("private", ["Personal level", "All levels"])
    kept = subjects("private", ["Server level", "Organization level", "Both levels", "Two From", "Other organization", "No level"])
    assert moved <= junk and not moved & inbox and kept <= inbox and not kept & junk, (inbox, junk)
    print("PASS in a mailbox in the mail domain each level alone, all three and a second From moved new mail to Junk; in the member's private"
          " mailbox only the personal list did; another organization's entry moved nothing; mail from before the domain was set stayed (B-2, B-4, B-6)")

def levels_shown():
    """B-8: a message in Junk names every level that blocks it now, by the rules of live blocking (B-4, B-5), and nothing of
    the lists above the member's own. Runs on the mailboxes that levels_blocking filled."""
    state = load_state()
    account, home = state["account"], state["home"]
    def shown(mailbox, subject, role="junk", **who):
        found = wait(lambda: find(mailbox, subject, role, **who), f"{subject} in {role}", 60)
        return api("GET", "/message", params={"id": found["id"]}, **who).get("blockedBy")
    by = lambda levels, entries=(): {"levels": list(levels), "entries": list(entries)}
    # levels_blocking took both.test off the organization's list again: it is the server's alone now, and that is what counts.
    expected = {"Server level": by(["server"]), "Organization level": by(["organization"]), "Both levels": by(["server"]),
                "Personal level": by(["personal"], ["spam.test"]), "All levels": by(["server", "organization", "personal"], ["spam.test"]),
                "Two From": by(["server"])}
    got = {subject: shown(account, f"{subject} (domain)") for subject in expected}
    assert got == expected, got
    print("PASS a message in Junk names each level that blocks it, alone and together, also for a second From field, and of the entries only the member's own")
    # B-4: in the member's private mailbox the lists above do not apply, so they are not named either.
    assert shown(home, "All levels (private)") == by(["personal"], ["spam.test"])
    assert shown(home, "Personal level (private)") == by(["personal"], ["spam.test"])
    # Outside Junk nothing is said, whoever the sender is.
    assert shown(account, "No level (domain)", "inbox") is None and shown(home, "Server level (private)", "inbox") is None
    print("PASS in a mailbox outside the mail domains only the personal level is named, and a message outside Junk says nothing about blocking")
    # B-5: in a shared mailbox the personal list is the owner's. A delegate is told nothing about it, and the delegate's own list never counts.
    delegate = dict(who=other_actor)
    granted = any(grant["actor"] == other_actor for grant in api("GET", "/accounts/access", params={"account": account})["grants"])
    if not granted:
        api("POST", "/accounts/grants", dict(granteeId=other_actor, access="full", label="Olivia"), params={"account": account})
    earlier = api("GET", "/settings/personal", **delegate)["values"].get(BLOCKED)
    change("/settings/personal", {BLOCKED: ["erin@example.test"]}, **delegate)
    assert shown(account, "All levels (domain)", **delegate) == by(["server", "organization"])
    assert shown(account, "Personal level (domain)", **delegate) == by([])
    submit_raw(raw_message("Delegate list only", ["Erin Example <erin@example.test>"]), "alice@example.test")
    arrived = wait(lambda: find(account, "Delegate list only") or settled(account) and None, "mail from a sender on the delegate's list", 120)
    api("POST", "/messages/move", dict(ids=[arrived["id"]], role="junk"))
    assert shown(account, "Delegate list only", **delegate) == by([]) and shown(account, "Delegate list only") == by([])
    change("/settings/personal", {BLOCKED: earlier}, **delegate)
    if not granted:
        api("DELETE", "/accounts/access", params={"account": account, "actor": other_actor})
        assert account not in [a["id"] for a in api("GET", "/accounts", **delegate)["items"]]
    print("PASS a delegate of a shared mailbox sees the server's and the organization's level but nothing of the owner's personal list, and the"
          " delegate's own list names nothing there")
    # B-6: the answer is about the lists as they are now.
    change("/settings/personal", {BLOCKED: []})
    assert shown(account, "Personal level (domain)") == by([]) and shown(account, "All levels (domain)") == by(["server", "organization"])
    change("/settings/personal", {BLOCKED: ["spam.test"]})
    assert shown(account, "Personal level (domain)") == by(["personal"], ["spam.test"])
    print("PASS after the member removed an entry the message no longer names the personal level, and names it again once the entry is back")

def levels_limit():
    """The most days to keep downloaded content (rule limit), and B-14 for a new organization limit."""
    state = load_state()
    account, home = state["account"], state["home"]
    days = lambda mailbox: effective(RETENTION)["byResource"][mailbox]
    old = (f"From: Bob Example <bob@example.test>\r\nTo: {HOME}\r\nSubject: Old private report\r\nMessage-ID: <{uuid4()}@example.test>\r\n"
           f"Date: {email.utils.format_datetime(email.utils.localtime() - __import__('datetime').timedelta(days=22))}\r\n"
           "Content-Type: text/plain; charset=utf-8\r\n\r\nSynthetic marmalade figures\r\n").encode()
    submit_raw(old, HOME)
    settled(home)
    target = wait(lambda: find(home, "Old private report") or settled(home) and None, "the old message", 120)
    # B-14 for a new server limit: a mailbox of Alice's in org-second, which never has a limit of its own in this phase,
    # holds a message of 27 days. Its content is downloaded before any limit exists.
    elsewhere = "limit-second@private.test"
    there = connect(elsewhere, **second)["id"]
    submit_raw((f"From: Bob Example <bob@example.test>\r\nTo: {elsewhere}\r\nSubject: Old report elsewhere\r\nMessage-ID: <{uuid4()}@example.test>\r\n"
                f"Date: {email.utils.format_datetime(email.utils.localtime() - __import__('datetime').timedelta(days=27))}\r\n"
                "Content-Type: text/plain; charset=utf-8\r\n\r\nSynthetic quince figures\r\n").encode(), elsewhere)
    settled(there, **second)
    far = wait(lambda: find(there, "Old report elsewhere", **second) or settled(there, **second) and None, "the old message in org-second", 120)
    cached_there = lambda: api("GET", "/messages", params={"view": "all", "q": "quince"}, **second)["items"]
    assert api("GET", "/message", params={"id": far["id"]}, **second)["body"]["text"].startswith("Synthetic quince figures") and cached_there()
    def at_server(address, password):
        """Every message in the mailbox's Inbox on the mail server, with its flags: (UID, flags, size)."""
        connection = imaplib.IMAP4_SSL("mail", 3993, ssl_context=server_tls())
        connection.login(address, password)
        try:
            assert connection.select("INBOX", readonly=True)[0] == "OK"
            fetched = answered(connection.uid("FETCH", "1:*", "(FLAGS RFC822.SIZE)"))
            # \Recent belongs to an IMAP session, not to the message.
            return sorted(part.decode().replace("\\Recent", "").replace("( ", "(").replace(" )", ")") for part in fetched if part)
        finally:
            connection.logout()
    server_before = {HOME: at_server(HOME, "home-secret"), elsewhere: at_server(elsewhere, "race-secret")}
    assert len(server_before[elsewhere]) == 1 and not any("Deleted" in line for lines in server_before.values() for line in lines), server_before
    cached = lambda: api("GET", "/messages", params={"view": "all", "q": "marmalade"})["items"]
    assert api("GET", "/message", params={"id": target["id"]})["body"]["text"].startswith("Synthetic marmalade figures") and cached()
    assert account_status(account)["retentionDays"] == 30 and account_status(home)["retentionDays"] is None
    assert days(home) is None and days(account) == {"min": None, "max": None, "minSource": None, "maxSource": None, "value": 30}

    assert change(SERVER, {RETENTION: {"max": 60}})["values"][RETENTION] == {"max": 60}
    assert days(account) == {"min": None, "max": 60, "minSource": None, "maxSource": "server", "value": 30} and days(home)["value"] == 60
    # An organization tightens the server's limit and never widens it. The refusal names only the permitted range.
    before = api("GET", ORGANIZATION)
    assert change(ORGANIZATION, {RETENTION: {"max": 90}}, expected=409, **olivia) == {"code": "LIMIT_CONFLICT", "min": None, "max": 60}
    assert api("GET", ORGANIZATION) == before
    assert change(ORGANIZATION, {RETENTION: {"max": 60}}, **olivia)["values"][RETENTION] == {"max": 60}
    time.sleep(40)
    assert cached(), "content within the limit was removed"
    assert cached_there(), "content within the server's limit was removed in another organization"
    assert change(ORGANIZATION, {RETENTION: {"max": 20}}, **olivia)["values"][RETENTION] == {"max": 20}
    # A server limit below an organization's stored one needs the server administrator's confirmation (levels_confirm).
    before = api("GET", SERVER)
    refused = change(SERVER, {RETENTION: {"max": 14}}, expected=409)
    assert set(refused) == {"code", "confirmation", "organizations"} and refused["code"] == "LIMIT_CONFIRMATION_REQUIRED", refused
    assert refused["organizations"] == ["org-first"] and api("GET", SERVER) == before, refused
    assert change(SERVER, {RETENTION: {"max": 25}})["values"][RETENTION] == {"max": 25}
    assert days(account) == {"min": None, "max": 20, "minSource": None, "maxSource": "organization", "value": 20}
    assert days(home) == {"min": None, "max": 20, "minSource": None, "maxSource": "organization", "value": 20}
    # Another organization has only the server's limit.
    assert RETENTION not in api("GET", ORGANIZATION, **second)["values"]
    print("PASS limits combine from the server down: an organization limit above the server's is refused with the permitted range, an equal or"
          " lower one is saved, a server limit below an organization's is not applied without a confirmation, and each account's days stay within both")

    settings = dict(displayName="Alice at home", email=HOME, provider="fixture", username=HOME)
    revision = lambda: {"If-Match": f'"{account_status(home)["revision"]}"'}
    assert api("PUT", "/accounts", dict(settings, retentionDays=21), params={"id": home}, headers=revision(), expected=409) == {"code": "LIMIT_CONFLICT", "min": None, "max": 20}
    assert api("PUT", "/accounts", dict(settings, retentionDays=20), params={"id": home}, headers=revision())["retentionDays"] == 20
    assert api("PUT", "/accounts", dict(settings), params={"id": home}, headers=revision())["retentionDays"] is None
    # The choice of 30 days was made before the limit. It stays stored, and saving the account again does not refuse it.
    mine = dict(displayName="Alice Example", email="alice@example.test", provider="fixture", username="alice@example.test", retentionDays=30)
    current = account_status(account)
    assert api("PUT", "/accounts", mine, params={"id": account}, headers={"If-Match": f'"{current["revision"]}"'})["retentionDays"] == 30
    assert days(account)["value"] == 20
    print("PASS a member's new choice above the limit is refused; one within it, clearing it and an earlier choice are kept")

    # B-14: the 22-day-old content in an account without a choice of its own goes from Mail, not from the mail server.
    wait(lambda: cached() == [], "the content older than the new limit to be removed", 120)
    assert "Old private report" in subjects_at(HOME, "home-secret")
    assert api("GET", "/message", params={"id": target["id"]})["body"]["text"].startswith("Synthetic marmalade figures")
    print("PASS downloaded content older than a new organization limit was removed from Mail only; the message stayed on the mail server")
    # The server's limit is 25 days now and org-second has none: the content of 27 days goes there too, by the server's
    # limit alone. Its header stays listed, and the message can be read again from the mail server.
    wait(lambda: cached_there() == [], "the content older than the new server limit to be removed", 120)
    assert find(there, "Old report elsewhere", **second)["id"] == far["id"], "the message is no longer listed"
    # Nothing was removed, marked deleted or otherwise changed on the mail server, in either mailbox.
    assert {HOME: at_server(HOME, "home-secret"), elsewhere: at_server(elsewhere, "race-secret")} == server_before, server_before
    assert "Old report elsewhere" in subjects_at(elsewhere, "race-secret")
    assert api("GET", "/message", params={"id": far["id"]}, **second)["body"]["text"].startswith("Synthetic quince figures")
    revision = [a for a in api("GET", "/accounts", **second)["items"] if a["id"] == there][0]["revision"]
    api("DELETE", "/accounts", params={"id": there}, headers={"If-Match": f'"{revision}"'}, **second)
    assert "Old report elsewhere" in subjects_at(elsewhere, "race-secret"), "removing the account from Mail removed mail from the server"
    print("PASS downloaded content older than a new server limit was removed from Mail only, in an organization without a limit of its own: the"
          " message stayed listed and readable, and no message on the mail server was removed or changed in either mailbox")

def levels_inherited():
    """A value set above a member reaches them until they make a choice of their own, and saving the preferences document
    for another reason is not such a choice. No level is locked here."""
    source = lambda: (effective(NOTIFY, **olivia) or {}).get("source")
    def save(**changes):
        """As a client does: read the document, change something, and send the whole of it back."""
        current = preferences(**olivia)
        return preferences(value=dict(current["value"], **changes), revision=current["revision"], **olivia)
    save(notifications=None)
    assert change(SERVER, {NOTIFY: {"value": True}})["values"][NOTIFY] == {"value": True, "locked": False}
    assert effective(NOTIFY, **olivia) == {"value": True, "source": "server", "locked": False}
    # 1. A save that has nothing to do with notifications leaves the choice unset and the source where it was.
    for mark_read in (False, True):
        save(markRead=mark_read)
        assert source() == "server", "saving another preference made the inherited notification value the member's own"
    # 4. So a later change at the level above still reaches the member.
    change(SERVER, {NOTIFY: {"value": False}})
    assert effective(NOTIFY, **olivia) == {"value": False, "source": "server", "locked": False}
    seen = preferences(**olivia)
    assert seen["value"]["notifications"] is None and seen["effective"] == {"notifications": {"value": False, "source": "server", "locked": False, "default": False}}, seen
    print("PASS saving another preference left the notification choice unset and its source the server, and a later change at the server reached the member")
    # 2. An intentional choice is the member's own, also when it equals what they inherit, and stays when the level above changes.
    chosen = save(notifications=False)
    assert chosen["value"]["notifications"] is False and chosen["effective"]["notifications"] == {"value": False, "source": "personal", "locked": False, "default": False}
    assert effective(NOTIFY, **olivia) == {"value": False, "source": "personal", "locked": False}
    change(SERVER, {NOTIFY: {"value": True}})
    assert effective(NOTIFY, **olivia) == {"value": False, "source": "personal", "locked": False}
    assert preferences(**olivia)["effective"]["notifications"] == {"value": False, "source": "personal", "locked": False, "default": True}
    save(markRead=False)
    save(markRead=True)
    assert effective(NOTIFY, **olivia) == {"value": False, "source": "personal", "locked": False}, "saving another preference lost the member's choice"
    print("PASS a choice equal to the inherited value was stored as the member's own and outlasted a change at the server and an unrelated save")
    # 3. Clearing the choice, with null or by leaving it out, returns to what the levels above say, now and later.
    cleared = save(notifications=None)
    assert cleared["value"]["notifications"] is None and cleared["effective"]["notifications"] == {"value": True, "source": "server", "locked": False, "default": True}
    assert effective(NOTIFY, **olivia) == {"value": True, "source": "server", "locked": False}
    save(notifications=True)
    current = preferences(**olivia)
    without = {name: value for name, value in current["value"].items() if name != "notifications"}
    assert preferences(value=without, revision=current["revision"], **olivia)["value"]["notifications"] is None
    assert source() == "server"
    change(ORGANIZATION, {NOTIFY: {"value": False}}, **olivia)
    assert effective(NOTIFY, **olivia) == {"value": False, "source": "organization", "locked": False}
    change(ORGANIZATION, {NOTIFY: None}, **olivia)
    change(SERVER, {NOTIFY: None})
    assert effective(NOTIFY, **olivia) is None and preferences(**olivia)["effective"]["notifications"] == {"value": False, "source": None, "locked": False, "default": False}
    print("PASS clearing the choice returned the member to the inherited value, and a later change above reached them again")

MARK, ADVANCE, UNDO, KEYS = (f"org.fuzzypeanut.mail.{name}" for name in ("mark-read", "advance-after-action", "undo-seconds", "keyboard-shortcuts"))
MINE = "/settings/personal"
# The settings a generic editor of personal settings handles, with their names in the preferences document.
DOCUMENT = {MARK: "markRead", ADVANCE: "advanceAfterAction", UNDO: "undoSeconds", KEYS: "keyboardShortcuts", NOTIFY: "notifications"}

def both_routes(**who):
    """Every editable personal setting read through the settings routes and through the preferences route: the same value.
    Returns the personal snapshot and the preferences answer."""
    mine, applied, document = api("GET", MINE, **who), api("GET", "/settings/effective", **who)["values"], preferences(**who)
    assert set(mine) == {"revision", "values"} and set(mine["values"]) <= {BLOCKED, *DOCUMENT}, mine
    assert {BLOCKED, *DOCUMENT} <= set(applied), applied
    value = document["value"]
    for setting in (MARK, ADVANCE, UNDO, KEYS):
        stored = value.get(DOCUMENT[setting])
        assert mine["values"].get(setting) == stored, (setting, mine, value)
        assert applied[setting] == (None if stored is None else {"value": stored, "source": "personal"}), (setting, applied[setting])
    chosen, notify = value["notifications"], document["effective"]["notifications"]
    assert mine["values"].get(NOTIFY) == (None if chosen is None else {"value": chosen, "locked": False}), (mine, chosen)
    assert applied[NOTIFY] == (None if notify["source"] is None else {name: notify[name] for name in ("value", "source", "locked")}), (applied[NOTIFY], notify)
    assert mine["values"].get(BLOCKED, []) == [entry["value"] for entry in applied[BLOCKED] if entry["source"] == "personal"]
    return mine, document

def levels_personal():
    """The personal settings that are values of the preferences document: one store, two routes. Each is written through
    /settings/personal with a single key, as a generic editor does, and read back through the preferences route."""
    for setting in DOCUMENT:
        change(MINE, {setting: None})
    start, _ = both_routes()
    assert set(start["values"]) <= {BLOCKED}, start
    for setting, value in ((MARK, False), (ADVANCE, False), (UNDO, 5), (NOTIFY, {"value": True, "locked": False}), (UNDO, 0), (UNDO, 30), (MARK, True), (KEYS, False)):
        before, document = both_routes()
        saved = change(MINE, {setting: value})
        assert saved == {"revision": before["revision"] + 1, "values": dict(before["values"], **{setting: value})}, saved
        after, read = both_routes()
        assert after == saved
        plain = value["value"] if setting == NOTIFY else value
        assert read["value"] == dict(document["value"], **{DOCUMENT[setting]: plain}) and read["revision"] == document["revision"] + 1, read
    print("PASS each editable personal setting was written through /settings/personal with a single key and read back, with the same value,"
          " through the preferences route; the settings routes and the preferences route agree on every one")

    # One store, and two revisions that each cover what their route shows.
    mine, document = both_routes()
    stale_settings = dict(revision=mine["revision"], requestId=str(uuid4()), values={ADVANCE: True})
    # 1. A preferences write that changes one of these values: the personal settings move on, and a settings write that
    #    names the earlier revision is stale.
    document = preferences(value=dict(document["value"], undoSeconds=7), revision=document["revision"])
    assert api("GET", MINE) == {"revision": mine["revision"] + 1, "values": dict(mine["values"], **{UNDO: 7})}
    assert api("PUT", MINE, stale_settings, expected=409) == {"code": "STALE_REVISION"}
    # 2. A preferences write that changes none of them leaves the personal settings' revision alone.
    mine, _ = both_routes()
    document = preferences(value=document["value"], revision=document["revision"])
    assert api("GET", MINE) == mine
    # 3. A settings write of one of these values: the document moves on, and a preferences write that names the earlier
    #    revision is stale. A settings write of the blocked senders leaves the document alone.
    request = dict(revision=mine["revision"], requestId=str(uuid4()), values={ADVANCE: True})
    saved = api("PUT", MINE, request)
    assert preferences(value=dict(document["value"], undoSeconds=9), revision=document["revision"], expected=412)["code"] == "STALE_REVISION"
    assert preferences()["revision"] == document["revision"] + 1 and preferences()["value"]["undoSeconds"] == 7
    assert api("PUT", MINE, request) == saved, "an exact retry returns the stored answer"
    assert api("PUT", MINE, dict(request, values={ADVANCE: False}), expected=409) == {"code": "REQUEST_ID_REUSED"}
    assert api("PUT", MINE, dict(request, requestId=str(uuid4())), expected=409) == {"code": "STALE_REVISION"}
    document = preferences()
    change(MINE, {BLOCKED: saved["values"].get(BLOCKED)})
    assert preferences()["revision"] == document["revision"]
    both_routes()
    print("PASS a change of one of these values through either route advanced both revisions: a stale write was refused on the settings route"
          " and on the preferences route, and an exact retry was answered from the record")

    # Refused: a value outside the limits or of the wrong shape, and a setting this route does not serve.
    before, document = both_routes()
    account = load_state()["account"]
    plugin = "org.fuzzypeanut.mail."
    refused = [{UNDO: 31}, {UNDO: -1}, {UNDO: 2.5}, {UNDO: "5"}, {UNDO: 300}, {UNDO: {"max": 5}}, {MARK: "yes"}, {MARK: 1}, {MARK: {"value": True}},
               {ADVANCE: []}, {KEYS: "off"}, {NOTIFY: True}, {NOTIFY: {"value": True, "locked": True}}, {NOTIFY: {"value": "on"}}, {NOTIFY: {"locked": False}},
               {NOTIFY: {"value": True, "source": "personal"}},
               # Kept for each account, a reference, private, of the levels above only, and unknown.
               {RETENTION: 30}, {RETENTION: {"byResource": {account: 30}}}, {RETENTION: None}, {plugin + "rules": []}, {plugin + "rules": None},
               {plugin + "default-account": account}, {plugin + "default-account": None}, {SIGNATURES: []}, {SIGNATURES: None}, {TEMPLATES: []},
               {DOMAINS: ["example.test"]}, {DOMAINS: None}, {plugin + "unknown": True}, {"markRead": False},
               # One refused key refuses the whole write.
               {MARK: False, plugin + "default-account": account}, {UNDO: 5, MARK: "no"}]
    for values in refused:
        change(MINE, values, expected=400)
    assert both_routes() == (before, document), "a refused write changed something"
    print(f"PASS {len(refused)} writes were refused whole and changed nothing: values outside their limits or shape, a member's lock, and settings"
          " that are kept for each account, a reference, private, of another level or unknown")

    # A value that a level above locked is refused, also clearing it; the member's stored choice stays for afterwards.
    assert before["values"][NOTIFY] == {"value": True, "locked": False}
    change(SERVER, {NOTIFY: {"value": False, "locked": True}})
    locked, document = both_routes()
    assert locked == before and document["effective"]["notifications"] == {"value": False, "source": "server", "locked": True, "default": False}
    for values in ({NOTIFY: {"value": False, "locked": False}}, {NOTIFY: {"value": True, "locked": False}}, {NOTIFY: None}, {NOTIFY: None, MARK: False}):
        change(MINE, values, expected=400)
    assert both_routes()[0] == before
    # The other settings are not locked.
    assert change(MINE, {MARK: False})["values"][MARK] is False
    change(SERVER, {NOTIFY: None})
    assert effective(NOTIFY) == {"value": True, "source": "personal", "locked": False}
    print("PASS while the server locked notifications a personal write of them, and clearing them, was refused and the stored choice stayed")

    # null clears the member's choice, one key at a time.
    for setting in DOCUMENT:
        before, document = both_routes()
        cleared = change(MINE, {setting: None})
        assert cleared == {"revision": before["revision"] + 1, "values": {name: value for name, value in before["values"].items() if name != setting}}
        after, read = both_routes()
        assert after == cleared and read["revision"] == document["revision"] + 1
        expected = dict(document["value"], notifications=None) if setting == NOTIFY else {k: v for k, v in document["value"].items() if k != DOCUMENT[setting]}
        assert read["value"] == expected, read
        assert api("GET", "/settings/effective")["values"][setting] is None
    assert set(both_routes()[0]["values"]) <= {BLOCKED}
    print("PASS null cleared each personal choice: it left the personal settings and the preferences document, and the effective value is unset")

def levels_lock():
    """New-mail notifications (rule override): the lowest level decides unless a level above locked its value."""
    def choose(value, **who):
        current = preferences(**who)
        return preferences(value=dict(current["value"], notifications=value), revision=current["revision"], **who)["effective"]["notifications"]["value"]
    shown = lambda **who: preferences(**who)["effective"]["notifications"]["value"]
    own = lambda **who: preferences(**who)["value"]["notifications"]
    assert choose(True) is True and choose(None, **olivia) is False
    assert effective(NOTIFY) == {"value": True, "source": "personal", "locked": False} and effective(NOTIFY, **olivia) is None
    assert change(SERVER, {NOTIFY: {"value": True}})["values"][NOTIFY] == {"value": True, "locked": False}
    assert effective(NOTIFY, **olivia) == {"value": True, "source": "server", "locked": False} and shown(**olivia) is True
    change(ORGANIZATION, {NOTIFY: {"value": False}}, **olivia)
    assert effective(NOTIFY, **olivia) == {"value": False, "source": "organization", "locked": False} and shown(**olivia) is False
    assert effective(NOTIFY) == {"value": True, "source": "personal", "locked": False} and shown() is True
    print("PASS without a lock the lowest level that set notifications decides: the member, else the organization, else the server")

    change(ORGANIZATION, {NOTIFY: {"value": False, "locked": True}}, **olivia)
    locked = {"value": False, "source": "organization", "locked": True}
    assert effective(NOTIFY) == locked and shown() is False
    # The member's write does not get past the lock, and does not lose the member's own choice either.
    assert choose(True) is False and effective(NOTIFY) == locked and own() is True
    assert choose(False) is False and own() is True
    assert preferences()["effective"]["notifications"] == {"value": False, "source": "organization", "locked": True, "default": False}
    # Another organization is not locked by this one.
    assert effective(NOTIFY, **second)["source"] != "organization" and effective(NOTIFY, **second)["locked"] is False
    change(SERVER, {NOTIFY: {"value": True, "locked": True}})
    above = {"value": True, "source": "server", "locked": True}
    assert effective(NOTIFY) == above and effective(NOTIFY, **olivia) == above and effective(NOTIFY, **second) == above and shown() is True
    # Only a level above can lock: the organization can't set a value that the server has locked, but may clear its own.
    before = api("GET", ORGANIZATION)
    change(ORGANIZATION, {NOTIFY: {"value": False}}, expected=400, **olivia)
    change(ORGANIZATION, {NOTIFY: {"value": True, "locked": True}}, expected=400, **olivia)
    assert api("GET", ORGANIZATION) == before
    assert NOTIFY not in change(ORGANIZATION, {NOTIFY: None}, **olivia)["values"]
    assert NOTIFY not in change(SERVER, {NOTIFY: None})["values"]
    assert effective(NOTIFY) == {"value": True, "source": "personal", "locked": False}, "the member's choice did not survive the locks"
    assert effective(NOTIFY, **olivia) is None
    assert choose(False) is False
    print("PASS a locked value ends the choice below it: the organization's lock overrode the member, the server's the organization; a member's"
          " write did not pass a lock, an organization could not set a value the server locked, and the member's own choice came back afterwards")

def levels_diagnosis():
    """Diagnosis shows a member's effective settings, and of a private setting only whether it is set."""
    path = diagnosis_of(other_actor)
    hers = preferences(**olivia)
    kept = dict(signatures=hers["value"]["signatures"], accountSignatures=hers["value"]["accountSignatures"], templates=hers["value"]["templates"])
    hers = preferences(value=dict(hers["value"], signatures=[], accountSignatures={}, templates=[]), revision=hers["revision"], **olivia)
    unset = api("GET", path)["values"]
    assert unset[SIGNATURES] == {"private": True, "set": False} and unset[TEMPLATES] == {"private": True, "set": False}, unset
    signature = dict(id=str(uuid4()), name="Synthetic signature name", text="SYNTHETIC-SIGNATURE-TEXT")
    template = dict(id=str(uuid4()), name="Synthetic template name", subject="SYNTHETIC-TEMPLATE-SUBJECT", html="<p>SYNTHETIC-TEMPLATE-BODY</p>")
    hers = preferences(value=dict(hers["value"], signatures=[signature], templates=[template]), revision=hers["revision"], **olivia)
    personal = api("GET", "/settings/personal", **olivia)
    api("PUT", "/settings/personal", dict(revision=personal["revision"], requestId=str(uuid4()), values={BLOCKED: ["diagnosed.test"]}), **olivia)
    text = api("GET", path, raw=True).decode()
    answer = json.loads(text)
    assert set(answer) == {"values"} and set(answer["values"]) == {setting["id"] for setting in declared()}, text
    assert answer["values"][SIGNATURES] == {"private": True, "set": True} and answer["values"][TEMPLATES] == {"private": True, "set": True}, text
    for private in ("SYNTHETIC", "Synthetic", signature["id"], template["id"]):
        assert private not in text, f"the diagnosis shows {private}"
    own = api("GET", "/settings/effective", **olivia)["values"]
    assert {setting: answer["values"][setting] for setting in own} == own
    assert {"value": "diagnosed.test", "source": "personal"} in answer["values"][BLOCKED]
    print("PASS a diagnosis shows the member's effective settings with their sources, and of signatures and templates only whether they are set:"
          " the raw response holds no name, text, ID or number of them")

    refusals = [api("GET", diagnosis_of(member), expected=403) for member in (LOAD_ACTORS[0], str(uuid4()))]
    refusals.append(api("GET", path, expected=403, **second))
    refusals.append(api("GET", diagnosis_of(alice_actor), expected=403, **olivia))
    assert all(set(refusal) == {"code", "message", "requestId"} and refusal["code"] == "ACCESS_DENIED" and refusal["message"] == refusals[0]["message"]
               for refusal in refusals), refusals
    for malformed in ("not-a-member", other_actor.upper(), other_actor.replace("-", "")):
        api("GET", diagnosis_of(malformed), expected=400)
    api("PUT", path, dict(revision=0, requestId=str(uuid4()), values={BLOCKED: []}), expected=405)
    # In org-second Alice may diagnose its members, and sees that organization's settings, not org-first's.
    there = api("GET", diagnosis_of(alice_actor), **second)["values"]
    assert not any(entry["value"] in ("orgblock.test", "diagnosed.test") for entry in there[BLOCKED]), there
    assert there[DOMAINS] == [{"value": "example.test", "source": "organization"}, {"value": "private.test", "source": "organization"}]
    print("PASS a diagnosis is refused alike for a member of no or another organization and without the permission; it has no write; and it shows"
          " only the delegated organization's settings")
    hers = preferences(**olivia)
    preferences(value=dict(hers["value"], **kept), revision=hers["revision"], **olivia)
    personal = api("GET", "/settings/personal", **olivia)
    api("PUT", "/settings/personal", dict(revision=personal["revision"], requestId=str(uuid4()), values={BLOCKED: None}), **olivia)
    save_state(levels_server=api("GET", SERVER), levels_organization=api("GET", ORGANIZATION), levels_unapplied=str(uuid4()))

def levels_unavailable():
    """Authorization can't read its policy and answers 503. Mail refuses: nothing is read, changed or replayed."""
    state = load_state()
    fresh = dict(revision=state["levels_server"]["revision"], requestId=state["levels_unapplied"], values={BLOCKED: ["unavailable.test"]})
    for method, path, body in (("GET", SERVER, None), ("GET", ORGANIZATION, None), ("GET", diagnosis_of(other_actor), None),
                               ("POST", diagnosis_of(alice_actor) + f"/test/{BLOCKED}", dict(inputs=dict(mailbox="alice@example.test", sender="a@spam.test"))),
                               ("PUT", SERVER, state["levels_replay"]), ("PUT", SERVER, fresh),
                               ("PUT", ORGANIZATION, dict(fresh, revision=state["levels_organization"]["revision"]))):
        refused = api(method, path, body, expected=503)
        assert set(refused) == {"code", "message", "requestId"} and refused["code"] == "MAIL_UNAVAILABLE", refused
    print("PASS while Authorization answered 503, Mail refused to read, write and diagnose, and did not repeat the stored answer of an earlier request")

def levels_available():
    state = load_state()
    assert api("GET", SERVER) == state["levels_server"] and api("GET", ORGANIZATION) == state["levels_organization"], "a refused write was applied"
    assert api("PUT", SERVER, state["levels_replay"]) == state["levels_saved"]
    print("PASS nothing refused during the outage was applied, and the exact retry gets its stored answer again once the permission is confirmed")

def levels_withdrawn():
    """The settings permissions are withdrawn; Alice and Olivia stay members of Mail."""
    state = load_state()
    assert api("PUT", SERVER, state["levels_replay"], expected=403)["code"] == "ACCESS_DENIED"
    for who in ({}, olivia):
        for path in (SERVER, ORGANIZATION, diagnosis_of(other_actor)):
            api("GET", path, expected=403, **who)
        api("PUT", ORGANIZATION, dict(revision=state["levels_organization"]["revision"], requestId=str(uuid4()), values={BLOCKED: []}), expected=403, **who)
    assert api("GET", "/settings/personal")["values"][BLOCKED] == ["spam.test"]
    # What the levels hold still applies to the member, who needs no permission to see their own effective settings.
    assert {"value": "serverblock.test", "source": "server"} in effective(BLOCKED)
    print("PASS after the permission was withdrawn an exact retry of an earlier successful write was refused like every other request,"
          " while the stored settings kept applying")

def levels_race_setup():
    """Blocker scenario: the server blocks a sender and no mail domain is set, so the block applies to no mailbox."""
    account = load_state()["account"]
    assert change(SERVER, {BLOCKED: ["racex.test"]})["values"] == {BLOCKED: ["racex.test"]}
    assert api("GET", ORGANIZATION)["values"] == {} and effective(DOMAINS) == []
    settled(account)

def levels_race_send():
    """New mail from that sender, and a synchronization that will read the levels to decide about it. run.sh holds that
    reader between two of its reads."""
    account = load_state()["account"]
    submit_raw(raw_message("Race block", ["Racer <a@racex.test>"]), "alice@example.test")
    wait(lambda: on_server("alice", {"Race block"}), "the message at the server")
    sync(account)

def levels_race():
    """Meanwhile the sender was removed at the server and then the mailbox's domain added by the organization, in that
    order. Before, between and after those two changes no settings blocked the sender."""
    account = load_state()["account"]
    settled(account)
    settled(account)
    assert all(entry["source"] == "personal" for entry in effective(BLOCKED)) and effective(DOMAINS) == [{"value": "example.test", "source": "organization"}]
    inbox, junk = folder_subjects("alice"), folder_subjects("alice", "Junk") or []
    assert "Race block" in inbox and "Race block" not in junk, "mail was moved by a combination of settings that was never in effect"
    assert "Race block" in {i["subject"] for i in all_pages({"view": "inbox"})}, "the message is hidden"
    everything = {BLOCKED: None, DOMAINS: None}
    assert change(SERVER, everything)["values"] == {} and change(ORGANIZATION, everything)["values"] == {}
    print("PASS a synchronization held between its reads of the levels, while a sender was unblocked at the server and then the mail domain added,"
          " moved nothing: it decided on one consistent view of the levels")

def declared():
    """Mail's settings declarations. tests/manifest.sh checks that the signed manifest declares exactly these."""
    with open(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "settings-declared.json")) as file:
        return json.load(file)

# The checks that the platform's administrative Gateway makes on an application's settings answers before it passes them on
# (components/gateway/src/browser/settings.rs: scalar, layer, valid_document, valid_conflict, resolved_item,
# diagnostic_value, diagnostic_reply). An answer that fails one is turned into 503 there.
def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)

def gw_scalar(field, value):
    kind = field["type"]
    return {"boolean": lambda: isinstance(value, bool), "text": lambda: isinstance(value, str), "number": lambda: is_number(value),
            "choice": lambda: isinstance(value, str) and value in field.get("choices", []),
            "list": lambda: isinstance(value, list) and len(value) <= 10000 and all(isinstance(item, str) for item in value)}[kind]()

def gw_layer(field, value):
    rule = field.get("rule")
    if rule in (None, "merge"):
        return gw_scalar(field, value)
    if not isinstance(value, dict):
        return False
    if rule == "override":
        return set(value) <= {"value", "locked"} and isinstance(value.get("locked", False), bool) and "value" in value and gw_scalar(field, value["value"])
    if rule == "limit":
        return bool(value) and set(value) <= {"min", "max"} and all(is_number(bound) for bound in value.values()) \
            and ("min" not in value or "max" not in value or value["min"] <= value["max"])
    return False

def gw_document(body, level):
    """A snapshot of the server or organization level: exactly revision and values, each value a declared setting of that level."""
    fields = {field["id"]: field for field in declared() if level in field["levels"]}
    return isinstance(body, dict) and set(body) == {"revision", "values"} and isinstance(body["revision"], int) and not isinstance(body["revision"], bool) \
        and 0 <= body["revision"] <= 9007199254740991 and isinstance(body["values"], dict) \
        and all(setting in fields and gw_layer(fields[setting], value) for setting, value in body["values"].items())

def gw_inherited(body):
    """An organization read that asked for the server's values (managed_reply): a snapshot and, beside it, values of
    settings declared at both levels that are neither private nor a reference."""
    fields = {field["id"]: field for field in declared() if {"server", "organization"} <= set(field["levels"])
              and field.get("private") is not True and "referenceType" not in field}
    if not isinstance(body, dict) or not isinstance(body.get("inherited"), dict):
        return False
    return gw_document({name: value for name, value in body.items() if name != "inherited"}, "organization") \
        and all(setting in fields and gw_layer(fields[setting], value) for setting, value in body["inherited"].items())

def gw_conflict(body, level):
    if not isinstance(body, dict):
        return False
    code = body.get("code")
    if code in ("STALE_REVISION", "REQUEST_ID_REUSED"):
        return len(body) == 1
    if code == "LIMIT_CONFLICT":
        return set(body) == {"code", "min", "max"} and all(body[bound] is None or is_number(body[bound]) for bound in ("min", "max"))
    if code == "LIMIT_CONFIRMATION_REQUIRED" and level == "server":
        organizations = body.get("organizations")
        return set(body) == {"code", "confirmation", "organizations"} and isinstance(body["confirmation"], str) and bool(body["confirmation"]) \
            and isinstance(organizations, list) and bool(organizations) and all(isinstance(item, str) and item for item in organizations) \
            and len(set(organizations)) == len(organizations)
    return False

def gw_resolved(field, item):
    if item is None:
        return True
    source = lambda level: isinstance(level, str) and level in field["levels"]
    rule = field.get("rule")
    if rule == "merge":
        return isinstance(item, list) and len(item) <= 30000 and all(isinstance(entry, dict) and set(entry) == {"value", "source"}
                                                                     and isinstance(entry["value"], str) and source(entry["source"]) for entry in item)
    if not isinstance(item, dict):
        return False
    if rule == "limit":
        if set(item) != {"min", "max", "minSource", "maxSource", "value"} or not is_number(item["value"]):
            return False
        def bound(name, origin, minimum):
            if item[name] is None:
                return item[origin] is None
            return source(item[origin]) and is_number(item[name]) and (item[name] <= item["value"] if minimum else item["value"] <= item[name])
        return bound("min", "minSource", True) and bound("max", "maxSource", False)
    return set(item) <= {"source", "value", "locked"} and isinstance(item.get("locked", False), bool) and source(item.get("source")) \
        and "value" in item and gw_scalar(field, item["value"])

def gw_diagnostic_value(field, item):
    if field.get("private") is True:
        return isinstance(item, dict) and set(item) == {"private", "set"} and item["private"] is True and isinstance(item["set"], bool)
    if "perResource" in field:
        return isinstance(item, dict) and set(item) == {"byResource"} and isinstance(item["byResource"], dict) and len(item["byResource"]) <= 10000 \
            and all(resource and len(resource) <= 256 and not any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in resource) and gw_resolved(field, value)
                    for resource, value in item["byResource"].items())
    return gw_resolved(field, item)

def gw_test_inputs(test, body):
    """What the Gateway sends on (test_inputs): the declared inputs and no other, none of them empty."""
    fields = {field["id"]: field for field in test["inputs"]}
    inputs = body.get("inputs") if isinstance(body, dict) else None
    return isinstance(inputs, dict) and len(body) == 1 and bool(inputs) and all(name in fields and isinstance(value, str) and value.strip()
        and len(value) <= fields[name]["maxLength"] and not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value) for name, value in inputs.items()) \
        and all(field.get("optional") is True or name in inputs for name, field in fields.items())

def gw_test_answer(field, body):
    """What the Gateway passes on (test_answer): one line, and at most 100 details of text, a declared level and a UTC time."""
    text = lambda value, limit: isinstance(value, str) and bool(value.strip()) and len(value) <= limit and not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value)
    return isinstance(body, dict) and set(body) == {"result", "details"} and text(body["result"], 500) and isinstance(body["details"], list) \
        and len(body["details"]) <= 100 and all(isinstance(detail, dict) and set(detail) <= {"text", "source", "since"} and text(detail.get("text"), 1000)
            and ("source" not in detail or detail["source"] in field["levels"])
            and ("since" not in detail or bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z", detail["since"], re.ASCII))) for detail in body["details"])

def gw_diagnosis(body):
    """Exactly values, with every declared setting, each in the shape of its declaration."""
    fields = declared()
    return isinstance(body, dict) and set(body) == {"values"} and isinstance(body["values"], dict) and len(body["values"]) == len(fields) \
        and all(field["id"] in body["values"] and gw_diagnostic_value(field, body["values"][field["id"]]) for field in fields)

def levels_conformance():
    """Mail's settings answers in exactly the shapes that the platform's administrative Gateway passes on."""
    account = load_state()["account"]
    by_id = {field["id"]: field for field in declared()}
    assert len(by_id) == 12
    # The checks themselves refuse what must not pass.
    assert not gw_diagnostic_value(by_id[MARK], True) and gw_diagnostic_value(by_id[MARK], {"value": True, "source": "personal"})
    assert not gw_diagnostic_value(by_id[MARK], {"value": True, "source": "server"}) and not gw_diagnostic_value(by_id[UNDO], {"value": "5", "source": "personal"})
    assert not gw_diagnostic_value(by_id[SIGNATURES], {"private": True, "set": True, "value": []}) and not gw_diagnostic_value(by_id[SIGNATURES], None)
    assert not gw_diagnostic_value(by_id[RETENTION], {"min": None, "max": 5, "minSource": None, "maxSource": "server", "value": 5})
    assert not gw_diagnostic_value(by_id[RETENTION], {"byResource": {"a": {"min": None, "max": 5, "minSource": None, "maxSource": "server", "value": 6}}})
    assert not gw_document({"revision": 1, "values": {MARK: True}}, "server") and not gw_document({"revision": 1, "values": {}, "inherited": {}}, "organization")
    assert not gw_document({"revision": 1, "values": {RETENTION: {"byResource": {}}}}, "server") and not gw_document({"revision": 1, "values": {NOTIFY: True}}, "server")
    assert not gw_conflict({"code": "STALE_REVISION", "message": "x"}, "server") and not gw_conflict({"code": "CONFLICT"}, "server")
    assert not gw_conflict({"code": "LIMIT_CONFIRMATION_REQUIRED", "confirmation": "x", "organizations": ["a"]}, "organization")

    # Values at every level, of every rule.
    answers = [("server", change(SERVER, {BLOCKED: ["conform-server.test"], DOMAINS: ["example.test"], RETENTION: {"max": 90}, NOTIFY: {"value": True}})),
               ("organization", change(ORGANIZATION, {BLOCKED: ["conform-organization.test"], DOMAINS: ["example.test"], RETENTION: {"max": 60},
                                                      NOTIFY: {"value": False, "locked": True}}, **olivia)),
               ("organization", change(ORGANIZATION, {RETENTION: {"max": 30}}, **second))]
    change(MINE, {MARK: False})
    change(MINE, {UNDO: 5})
    mine = preferences()
    preferences(value=dict(mine["value"], defaultAccount=account), revision=mine["revision"])
    answers += [("server", api("GET", SERVER)), ("organization", api("GET", ORGANIZATION)), ("organization", api("GET", ORGANIZATION, **olivia)),
                ("organization", api("GET", ORGANIZATION, **second))]
    for level, body in answers:
        assert gw_document(body, level), (level, body)
    # Platform PRD 0066 S-14: asked for, the server's values stand beside the organization's own, and nothing else does.
    assert not gw_inherited({"revision": 1, "values": {}}) and not gw_inherited({"revision": 1, "values": {}, "inherited": {MARK: True}})
    assert not gw_inherited({"revision": 1, "values": {}, "inherited": {RETENTION: {"byResource": {}}}})
    api("GET", SERVER, expected=403, **second)
    raw = api("GET", ORGANIZATION, headers=INHERIT, raw=True, **second)
    seen = json.loads(raw)
    assert gw_inherited(seen) and seen == dict(api("GET", ORGANIZATION, **second), inherited=api("GET", SERVER)["values"]), seen
    assert set(seen["inherited"]) == {BLOCKED, DOMAINS, RETENTION, NOTIFY}, seen
    assert b"conform-organization.test" not in raw and b"org-first" not in raw, raw
    assert gw_document(api("GET", SERVER, headers=INHERIT), "server")
    print("PASS an organization administrator without the server permission reads the server's four values beside the organization's own,"
          " in the shape the Gateway passes on, and nothing of another organization")
    print(f"PASS {len(answers)} answers to reads and writes of the server and organization levels are exactly a revision and the values of settings"
          " declared at that level, each in the shape of its rule")

    server, organization = api("GET", SERVER), api("GET", ORGANIZATION, **olivia)
    used = dict(revision=server["revision"], requestId=str(uuid4()), values={BLOCKED: ["conform-server.test"]})
    api("PUT", SERVER, used)
    conflicts = [("server", api("PUT", SERVER, dict(used, requestId=str(uuid4())), expected=409)),
                 ("server", api("PUT", SERVER, dict(used, values={BLOCKED: []}), expected=409)),
                 ("server", change(SERVER, {RETENTION: {"max": 45}}, expected=409)),
                 ("organization", api("PUT", ORGANIZATION, dict(revision=organization["revision"] + 7, requestId=str(uuid4()), values={BLOCKED: []}), expected=409, **olivia)),
                 ("organization", change(ORGANIZATION, {RETENTION: {"max": 91}}, expected=409, **olivia))]
    assert [body["code"] for _, body in conflicts] == ["STALE_REVISION", "REQUEST_ID_REUSED", "LIMIT_CONFIRMATION_REQUIRED", "STALE_REVISION", "LIMIT_CONFLICT"], conflicts
    for level, body in conflicts:
        assert gw_conflict(body, level), (level, body)
    print("PASS every conflict of the server and organization routes is exactly its contract shape: a code alone, a code with the permitted range,"
          " or at the server level a code with a confirmation and the affected organizations")

    # Diagnosis: every declared setting, in the shape of its declaration. The effective settings use the same shapes.
    table = {}
    for member in (alice_actor, other_actor):
        body = api("GET", diagnosis_of(member))
        for field in declared():
            item = body.get("values", {}).get(field["id"], "missing")
            assert item != "missing" and gw_diagnostic_value(field, item), (member, field["id"], item)
            table.setdefault(field["id"], item)
        assert gw_diagnosis(body), body
        own = api("GET", "/settings/effective", who=member)["values"]
        assert all(setting in by_id and gw_diagnostic_value(by_id[setting], item) for setting, item in own.items()), own
        assert {setting: body["values"][setting] for setting in own} == own
    hers = api("GET", diagnosis_of(alice_actor))["values"]
    assert hers[MARK] == {"value": False, "source": "personal"} and hers[UNDO] == {"value": 5, "source": "personal"} and hers[ADVANCE] is None, hers
    assert hers["org.fuzzypeanut.mail.default-account"] == {"value": account, "source": "personal"}, hers
    assert hers[NOTIFY] == {"value": False, "source": "organization", "locked": True}
    rules = [rule["id"] for rule in api("GET", "/rules", params={"account": account})["rules"]]
    listed = hers["org.fuzzypeanut.mail.rules"]["byResource"]
    assert account in listed and set(listed) == set(hers[RETENTION]["byResource"]), listed
    assert (listed[account] or {"value": [], "source": "personal"}) == {"value": rules, "source": "personal"}, (listed, rules)
    for setting in sorted(table):
        print(f"SHAPE {setting} {json.dumps(table[setting])[:160]}")
    print("PASS a diagnosis holds every one of the 12 declared settings in the shape of its declaration: a private one only as a marker, one"
          " kept for each account by account, a setting without a rule as a value with its source or null, never a bare value")

    preferences(value=dict(preferences()["value"], defaultAccount=mine["value"].get("defaultAccount")), revision=preferences()["revision"])
    change(MINE, {MARK: None})
    change(MINE, {UNDO: None})
    everything = {BLOCKED: None, DOMAINS: None, RETENTION: None, NOTIFY: None}
    assert change(ORGANIZATION, everything, **olivia)["values"] == {} and change(ORGANIZATION, {RETENTION: None}, **second)["values"] == {}
    assert change(SERVER, everything)["values"] == {}

def remove_account(account, **who):
    """Remove an account at its current revision, which a synchronization may move meanwhile."""
    for _ in range(20):
        current = [a for a in api("GET", "/accounts", **who)["items"] if a["id"] == account]
        if not current:
            return
        if api("DELETE", "/accounts", params={"id": account}, headers={"If-Match": f'"{current[0]["revision"]}"'}, expected=(200, 412), **who).get("deleted"):
            return
    raise AssertionError(f"account {account} could not be removed")

def connect(address, days=None, expected=201, **who):
    """A mailbox on the fixture mail server and an account for it."""
    greenmail("POST", "/api/user", dict(email=address, login=address, password="race-secret"))
    settings = dict(displayName="Fixture", email=address, provider="fixture", username=address, password="race-secret")
    if days is not None:
        settings["retentionDays"] = days
    return api("POST", "/accounts", settings, expected=expected, **who)

# A member's choice of days to keep content against a limit that is lowered at the same moment (tests/run.sh,
# retention_race). The phases get the scenario as arguments: update or create, the level of the limit, and what run.sh
# holds meanwhile.
def race_address():
    return "race-" + "-".join(sys.argv[2:5]) + "@private.test"

def race_limit_path():
    return SERVER if sys.argv[3] == "server" else ORGANIZATION

def race_accounts():
    return [a for a in api("GET", "/accounts")["items"] if a.get("email") == race_address()]

def retention_race_setup():
    """No limit at either level, and for an update an account without a choice of days."""
    for stale in ("race-member.json", "race-limit.json"):
        (root / stale).unlink(missing_ok=True)
    for path in (SERVER, ORGANIZATION):
        change(path, {RETENTION: None})
    for account in race_accounts():
        remove_account(account["id"])
    if sys.argv[2] == "update":
        created = connect(race_address())
        settled(created["id"])
        assert account_status(created["id"])["retentionDays"] is None

def retention_race_member():
    """The member chooses 45 days: for a new account, or for the account that has no choice yet."""
    if sys.argv[2] == "create":
        answer = connect(race_address(), days=45, expected=(201, 409))
    else:
        account = race_accounts()[0]
        settings = dict(displayName="Fixture", email=race_address(), provider="fixture", username=race_address(), retentionDays=45)
        answer = api("PUT", "/accounts", settings, params={"id": account["id"]}, headers={"If-Match": f'"{account["revision"]}"'}, expected=(200, 409))
    write("race-member.json", answer)

def retention_race_limit():
    """An administrator lowers the limit to 20 days."""
    write("race-limit.json", change(race_limit_path(), {RETENTION: {"max": 20}}))

def retention_race_check():
    """Exactly one of two outcomes. Either the member saved first: the choice is stored, and the limit that follows applies
    to it by its own rules (it stays stored, and 20 days are in effect). Or the limit was first: the member is refused
    with the permitted range, and no choice is stored."""
    kind, level, gate, order = sys.argv[2:6]
    member, limit = (json.loads((root / name).read_text()) for name in ("race-member.json", "race-limit.json"))
    assert limit["values"][RETENTION] == {"max": 20}, limit
    accounts = race_accounts()
    stored = accounts[0]["retentionDays"] if accounts else None
    scenario = f"{kind} against a limit of the {level} while run.sh held the {gate} {'table' if gate == 'account' else 'row'}"
    if "code" in member:
        assert member == {"code": "LIMIT_CONFLICT", "min": None, "max": 20}, (scenario, member)
        assert stored is None and len(accounts) == (1 if kind == "update" else 0), f"{scenario}: the member was refused, and yet {stored} days are stored"
        outcome = "the limit was first: the member was refused with the permitted range, and no choice was stored"
    else:
        assert order == "member-first", (f"{scenario}: a choice of {stored} days was stored after the limit of 20 days was in force:"
                                         f" the limit write had finished while the member's write was still waiting ({member})")
        assert stored == 45 and member["retentionDays"] == 45 and len(accounts) == 1, (scenario, member, accounts)
        days = effective(RETENTION)["byResource"][accounts[0]["id"]]
        assert days == {"min": None, "max": 20, "minSource": None, "maxSource": level, "value": 20}, (scenario, days)
        outcome = "the member saved first: the choice is stored, and of the limit that followed 20 days are in effect"
    assert order == "member-first" or "code" in member, f"{scenario}: the limit was in force first, and the member's write went through"
    for account in accounts:
        remove_account(account["id"])
    for path in (SERVER, ORGANIZATION):
        change(path, {RETENTION: None})
    print(f"PASS {scenario}: {outcome}")

def levels_references():
    """A reference in the settings is to something the member can use now: checked when it is saved and when it is read."""
    account = load_state()["account"]
    default, rules = "org.fuzzypeanut.mail.default-account", "org.fuzzypeanut.mail.rules"
    hers, elsewhere = dict(who=other_actor), dict(org="org-second")
    def save(value, expected=200, raw=False, **who):
        """Save the document with this default account. With raw: the refusal as it was sent, without the ID that every
        answer to a request carries and that differs for every request."""
        current = preferences(**who)
        answer = api("PUT", "/preferences", dict(current["value"], defaultAccount=value), headers={"If-Match": f'"{current["revision"]}"'},
                     expected=expected, raw=raw, **who)
        if not raw:
            return answer
        request = json.loads(answer).get("requestId", "")
        assert request and answer.count(request.encode()) == 1, answer
        return answer.replace(request.encode(), b"")
    def shown(member=alice_actor, **who):
        """What the member sees and what an administrator's diagnosis of the member shows."""
        return effective(default, who=member, **who), api("GET", diagnosis_of(member))["values"][default]
    def resources(setting, member=alice_actor):
        own, diagnosed = effective(setting, who=member)["byResource"], api("GET", diagnosis_of(member))["values"][setting]["byResource"]
        assert set(own) == set(diagnosed), (own, diagnosed)
        return set(own)
    original = preferences()["value"].get("defaultAccount")
    for stale in [a for a in api("GET", "/accounts")["items"] if a.get("email") == "refs@private.test"]:
        remove_account(stale["id"])
    spare = connect("refs@private.test")["id"]
    theirs = connect("refs-olivia@private.test", **hers)["id"]
    abroad = connect("refs-second@private.test", **elsewhere)["id"]
    is_ = lambda value: {"value": value, "source": "personal"}

    # A valid reference: the member's own account.
    assert save(spare)["value"]["defaultAccount"] == spare and shown() == (is_(spare), is_(spare))
    assert spare in resources(RETENTION) and spare in resources(rules) and account in resources(rules)
    assert theirs not in resources(RETENTION) and resources(RETENTION, other_actor) == resources(rules, other_actor) == {theirs}
    print("PASS a member's own account was saved as the default account, and the member and a diagnosis both see it")

    # Not the member's to use: no account at all, another member's in the same organization, one in another organization,
    # and something that is no ID. One refusal for all of them: the same status and, apart from the request's own ID, the
    # same bytes.
    before = preferences()
    refusals = {name: save(value, expected=400, raw=True) for name, value in
                dict(invented=str(uuid4()), another=theirs, abroad=abroad, malformed="not-an-account").items()}
    assert len(set(refusals.values())) == 1, f"a refused reference tells what exists: {refusals}"
    assert save(spare, expected=400, raw=True, **hers) == save(account, expected=400, raw=True, **hers) == refusals["invented"]
    assert save(spare, expected=400, raw=True, **elsewhere) == refusals["invented"]
    assert preferences() == before and shown() == (is_(spare), is_(spare))
    assert shown(other_actor) == (None, None)
    print("PASS an invented ID, another member's account, an account of another organization and a malformed ID were refused as the default"
          " account with one and the same answer, and nothing was stored")

    # The account is removed: the reference no longer resolves and is reported as no choice. The stored document is not
    # rewritten by a read, and saving it again with other changes is not refused for the reference it already held.
    remove_account(spare)
    assert shown() == (None, None), f"a removed account is still reported as the default account: {shown()}"
    assert spare not in resources(RETENTION) and spare not in resources(rules)
    kept = preferences()
    assert kept["value"]["defaultAccount"] == spare and kept["revision"] == before["revision"]
    again = api("PUT", "/preferences", dict(kept["value"], undoSeconds=20), headers={"If-Match": f'"{kept["revision"]}"'})
    assert again["value"]["defaultAccount"] == spare and again["value"]["undoSeconds"] == 20 and shown() == (None, None)
    assert save(str(uuid4()), expected=400, raw=True) == refusals["invented"]
    assert save(None)["value"]["defaultAccount"] is None
    assert save(spare, expected=400, raw=True) == refusals["invented"], "a removed account was accepted as a new choice"
    api("PUT", "/preferences", dict(preferences()["value"], undoSeconds=kept["value"].get("undoSeconds", 10)), headers={"If-Match": f'"{preferences()["revision"]}"'})
    print("PASS after its account was removed the default account read as unset for the member and in a diagnosis, the rules and days of that"
          " account were gone from both, the stored document was left as it was and could still be saved, and the removed ID was no new choice")

    # A shared mailbox is a supported choice while the access lasts: shared with the organization, then granted to one member.
    api("PUT", "/accounts/access", dict(shared="read"), params={"account": account})
    assert save(account, **hers)["value"]["defaultAccount"] == account and shown(other_actor) == (is_(account), is_(account))
    assert resources(RETENTION, other_actor) == {theirs}, "the days of a shared mailbox are its owner's"
    api("PUT", "/accounts/access", dict(shared="none"), params={"account": account})
    assert shown(other_actor) == (None, None), f"a mailbox that is no longer shared is still reported as the default account: {shown(other_actor)}"
    assert preferences(**hers)["value"]["defaultAccount"] == account
    code = api("POST", "/accounts/invitations", dict(access="read"), params={"account": account})["code"]
    api("POST", "/accounts/join", dict(code=code, label="Olivia"), **hers)
    assert shown(other_actor) == (is_(account), is_(account))
    api("DELETE", "/accounts/access", params={"account": account, "actor": other_actor})
    assert shown(other_actor) == (None, None), f"a mailbox whose grant was withdrawn is still reported as the default account: {shown(other_actor)}"
    assert save(theirs, **hers)["value"]["defaultAccount"] == theirs and shown(other_actor) == (is_(theirs), is_(theirs))
    assert save(account, expected=400, raw=True, **hers) == refusals["invented"]
    print("PASS a mailbox shared with the organization, and one granted to the member, was a default account for exactly as long as the access"
          " lasted: afterwards it read as unset for the member and in a diagnosis, and could not be chosen again")

    save(None, **hers)
    remove_account(theirs, **hers)
    remove_account(abroad, **elsewhere)
    save(original if original in {a["id"] for a in api("GET", "/accounts")["items"]} else None)

def levels_references_groups():
    """A default account that a member reaches only through a group. Authorization tells Mail a member's groups only for
    that member's own request: the member sees it, also in a diagnosis of themselves, and nobody else's groups stand in."""
    account = load_state()["account"]
    default = "org.fuzzypeanut.mail.default-account"
    hers, third = dict(who=other_actor), dict(who=third_actor)
    is_ = {"value": account, "source": "personal"}
    def save(value, **who):
        current = preferences(**who)
        return api("PUT", "/preferences", dict(current["value"], defaultAccount=value), headers={"If-Match": f'"{current["revision"]}"'}, **who)
    diagnosed = lambda member, by: api("GET", diagnosis_of(member), who=by)["values"][default]
    api("POST", "/accounts/grants", dict(groupId="mail-team", access="read"), params={"account": account})
    assert account in {a["id"] for a in api("GET", "/accounts", **hers)["items"]} and account not in {a["id"] for a in api("GET", "/accounts", **third)["items"]}
    assert save(account, **hers)["value"]["defaultAccount"] == account
    assert effective(default, **hers) == is_
    assert diagnosed(other_actor, other_actor) == is_, f"a member's diagnosis of themselves differs from their effective settings: {diagnosed(other_actor, other_actor)}"
    assert diagnosed(other_actor, alice_actor) is None, "a diagnosis showed a group's account though the operator admitted no group for diagnosis"
    print("PASS a default account reached only through a group shows in the member's effective settings and in the member's diagnosis of"
          " themselves, and reads as unset in another administrator's diagnosis of that member while the operator admits no group for diagnosis")

    # Platform PRD 0066 S-8: the operator admits mail-team for diagnosis. Authorization then confirms to Mail, for an
    # authorized diagnosis, that the member is in a group with a grant on the account, and the reference is shown.
    group_admission(diagnosis=True)
    assert diagnosed(other_actor, alice_actor) == is_, "an admitted group did not show the member's default account in a diagnosis"
    assert api("GET", diagnosis_of(other_actor))["values"] == api("GET", diagnosis_of(other_actor), who=other_actor)["values"]
    # Through the workspace Gateway nothing of it is reachable, with the group admitted.
    api("GET", diagnosis_of(other_actor), expected=403, gateway=WORKSPACE_GATEWAY)
    print("PASS with the group admitted for diagnosis an administrator's diagnosis showed the default account that the member reaches through it,"
          " and equalled the member's own diagnosis of themselves")
    # The cases below run with the group admitted: Authorization is asked about the third member and denies.

    # A third member holds a reference to the same mailbox from a time when it was shared with everyone, and has no access
    # now. Olivia, who diagnoses, is in the group that has access; Alice, who diagnoses, owns the mailbox. Neither's access
    # makes it the third member's.
    api("PUT", "/accounts/access", dict(shared="read"), params={"account": account})
    assert save(account, **third)["value"]["defaultAccount"] == account and effective(default, **third) == is_
    api("PUT", "/accounts/access", dict(shared="none"), params={"account": account})
    assert effective(default, **third) is None and preferences(**third)["value"]["defaultAccount"] == account
    assert diagnosed(third_actor, other_actor) is None, "the diagnosing administrator's group gave another member an account"
    assert diagnosed(third_actor, alice_actor) is None, "the diagnosing administrator's own mailbox was shown as another member's"
    assert diagnosed(other_actor, other_actor) == is_
    print("PASS an administrator in a group with access to a mailbox, and the mailbox's owner, each saw it as unset in the diagnosis of a member"
          " who has no access to it")

    api("DELETE", "/accounts/access", params={"account": account, "group": "mail-team"})
    assert diagnosed(other_actor, alice_actor) is None, "a withdrawn grant still showed the account in a diagnosis"
    group_admission()
    assert effective(default, **hers) is None and diagnosed(other_actor, other_actor) is None and diagnosed(other_actor, alice_actor) is None
    assert preferences(**hers)["value"]["defaultAccount"] == account
    save(None, **hers)
    save(None, **third)
    print("PASS after the group's grant was withdrawn the default account read as unset in the member's effective settings, in the member's own"
          " diagnosis and in another administrator's")

def openapi_conflicts():
    """Every kind of 409 that creating and updating an account and the three settings writes answer, as the service sent
    it, recorded with its operation. tests/openapi.sh validates the record against mail.openapi.json."""
    account = load_state()["account"]
    records = []
    def record(method, path, body):
        records.append(dict(method=method.lower(), path=path, status=409, body=body))
        return body
    def reused(path, values, **who):
        """A stale write and a request ID used again for another change."""
        current = api("GET", path, **who)
        used = dict(revision=current["revision"], requestId=str(uuid4()), values=values)
        api("PUT", path, used, **who)
        assert record("PUT", path, api("PUT", path, dict(used, requestId=str(uuid4())), expected=409, **who))["code"] == "STALE_REVISION"
        other = {name: None for name in values}
        assert record("PUT", path, api("PUT", path, dict(used, values=other), expected=409, **who))["code"] == "REQUEST_ID_REUSED"
        change(path, other, **who)
    for path in (ORGANIZATION, SERVER):
        change(path, {RETENTION: None})
    change(SERVER, {RETENTION: {"max": 20}})
    current = account_status(account)
    mine = dict(displayName=current["displayName"], email=current["email"], provider="fixture", username=current["email"], retentionDays=45)
    assert current.get("retentionDays") != 45
    body = record("PUT", "/accounts", api("PUT", "/accounts", mine, params={"id": account}, headers={"If-Match": f'"{current["revision"]}"'}, expected=409))
    assert body == {"code": "LIMIT_CONFLICT", "min": None, "max": 20}, body
    assert record("POST", "/accounts", connect("openapi@private.test", days=45, expected=409)) == body
    assert record("POST", "/accounts", api("POST", "/accounts", ACCOUNT, expected=409))["code"] == "ACCOUNT_EXISTS"
    assert record("PUT", ORGANIZATION, change(ORGANIZATION, {RETENTION: {"max": 25}}, expected=409)) == {"code": "LIMIT_CONFLICT", "min": None, "max": 20}
    change(ORGANIZATION, {RETENTION: {"max": 15}})
    assert record("PUT", SERVER, change(SERVER, {RETENTION: {"max": 10}}, expected=409))["code"] == "LIMIT_CONFIRMATION_REQUIRED"
    for path in (ORGANIZATION, SERVER):
        change(path, {RETENTION: None})
    reused(SERVER, {BLOCKED: ["openapi.test"]})
    reused(ORGANIZATION, {BLOCKED: ["openapi.test"]})
    reused(MINE, {MARK: True})
    write("openapi-conflicts.json", records)

def levels_confirm():
    """A server limit below what organizations have stored: the server administrator is shown which organizations and has
    to confirm exactly that change (settings v1; the owner's decision of 2026-12-24). Alice and Olivia are both server
    administrators here."""
    state = load_state()
    # The private mailbox exists once the levels phase has run; a run of this phase alone has only the first account.
    account, home = state["account"], state.get("home")
    days = lambda mailbox, **who: effective(RETENTION, **who)["byResource"][mailbox]
    snapshots = lambda: (api("GET", SERVER), api("GET", ORGANIZATION), api("GET", ORGANIZATION, **second))
    limit = lambda value: {RETENTION: {"max": value}}
    def challenged(body, organizations, **who):
        """The write is answered with a challenge in exactly the contract's shape, for these organizations."""
        answer = api("PUT", SERVER, body, expected=(200, 409), **who)
        assert set(answer) == {"code", "confirmation", "organizations"} and answer["code"] == "LIMIT_CONFIRMATION_REQUIRED", \
            f"a server limit that overrides organizations was not held for confirmation: {answer}"
        assert answer["organizations"] == organizations, answer
        assert isinstance(answer["confirmation"], str) and answer["confirmation"], answer
        return answer["confirmation"]
    assert change(SERVER, limit(90))["values"][RETENTION] == {"max": 90}
    assert change(ORGANIZATION, limit(60), **olivia)["values"][RETENTION] == {"max": 60}
    assert change(ORGANIZATION, limit(30), **second)["values"][RETENTION] == {"max": 30}
    # A server limit that is below no organization's needs no confirmation: equal to one, and above the other.
    assert change(SERVER, limit(60))["values"][RETENTION] == {"max": 60}
    before = snapshots()

    request = dict(revision=before[0]["revision"], requestId=str(uuid4()), values=limit(45))
    issued = challenged(request, ["org-first"])
    assert challenged(request, ["org-first"]) == issued, "the same request gets the same challenge: it was not recorded as answered"
    # The challenge belongs to the change, not to the request: another request for the same change gets the same one.
    assert challenged(dict(request, requestId=str(uuid4())), ["org-first"]) == issued
    # Every organization with a higher limit, sorted, each once.
    assert challenged(dict(request, requestId=str(uuid4()), values=limit(20)), ["org-first", "org-second"]) != issued
    assert snapshots() == before, "a write that needs a confirmation changed something"
    print("PASS a server limit below an organization's stored limit was answered with exactly code, confirmation and the affected organizations,"
          " sorted, and changed nothing; a limit below none needed no confirmation")

    # Only the server route discloses organizations. An organization's own conflict names the permitted range and no more,
    # and neither the organization nor the personal route takes a confirmation.
    assert change(ORGANIZATION, limit(61), expected=409, **olivia) == {"code": "LIMIT_CONFLICT", "min": None, "max": 60}
    assert change(ORGANIZATION, limit(61), expected=409, **second) == {"code": "LIMIT_CONFLICT", "min": None, "max": 60}
    for path, values, who in ((ORGANIZATION, limit(50), olivia), (ORGANIZATION, limit(61), olivia), (MINE, {MARK: True}, {})):
        revision = api("GET", path, **who)["revision"]
        api("PUT", path, dict(revision=revision, requestId=str(uuid4()), values=values, confirmation=issued), expected=400, **who)
    for text in (api("GET", ORGANIZATION, raw=True, **olivia), api("GET", ORGANIZATION, raw=True, **second)):
        assert b"organizations" not in text and b"org-" not in text, text
    assert snapshots() == before
    print("PASS the organization route named no organization: its limit conflict held only the permitted range, and a confirmation was refused"
          " on the organization and personal routes")

    # The confirmation fits one change only.
    confirmed = dict(request, confirmation=issued)
    reuse = "a confirmation was accepted for a change it was not issued for: "
    def not_accepted(body, organizations, why, fresh=True, **who):
        answer = api("PUT", SERVER, body, expected=(200, 409), **who)
        assert answer.get("code") == "LIMIT_CONFIRMATION_REQUIRED" and answer["organizations"] == organizations, reuse + why + f" {answer}"
        assert set(answer) == {"code", "confirmation", "organizations"} and (answer["confirmation"] != issued) == fresh, reuse + why + f" {answer}"
    not_accepted(dict(confirmed, values=limit(44)), ["org-first"], "another value")
    not_accepted(dict(confirmed, values=dict(limit(45), **{BLOCKED: ["more.test"]})), ["org-first"], "more values")
    not_accepted(confirmed, ["org-first"], "another administrator", **olivia)
    not_accepted(dict(request, confirmation="0" * 64), ["org-first"], "a made-up confirmation", fresh=False)
    for malformed in ("", 5, ["x"], {"confirmation": issued}, "x" * 129):
        api("PUT", SERVER, dict(request, confirmation=malformed), expected=400)
    # A confirmation that a write does not need confirms something else.
    api("PUT", SERVER, dict(request, requestId=str(uuid4()), values=limit(60), confirmation=issued), expected=400)
    api("PUT", SERVER, dict(request, requestId=str(uuid4()), values={BLOCKED: ["more.test"]}, confirmation=issued), expected=400)
    assert snapshots() == before
    # The affected organization lowered its limit, still above the proposal: the set is the same, its settings are not.
    assert change(ORGANIZATION, limit(50), **olivia)["values"][RETENTION] == {"max": 50}
    not_accepted(confirmed, ["org-first"], "after the affected organization changed its limit")
    # Another organization raised its limit above the proposal: the set changed.
    assert change(ORGANIZATION, limit(50), **second)["values"][RETENTION] == {"max": 50}
    not_accepted(confirmed, ["org-first", "org-second"], "after another organization raised its limit")
    assert change(ORGANIZATION, limit(30), **second)["values"][RETENTION] == {"max": 30}
    not_accepted(confirmed, ["org-first"], "after the set of affected organizations changed and changed back")
    assert api("GET", SERVER) == before[0]
    # The server's revision moved: the write is stale before anything else, with or without the confirmation.
    moved = change(SERVER, {BLOCKED: ["moved.test"]})
    assert api("PUT", SERVER, confirmed, expected=409) == {"code": "STALE_REVISION"}
    assert api("PUT", SERVER, request, expected=409) == {"code": "STALE_REVISION"}
    not_accepted(dict(confirmed, revision=moved["revision"]), ["org-first"], "after the server's revision moved")
    assert api("GET", SERVER) == moved
    print("PASS a confirmation was not accepted for other values, from another administrator, after an organization"
          " changed its limit, after the affected set changed, or after the server's revision moved; a made-up one neither; nothing was written")

    # Confirmed: the limit applies. The confirming write is a new request, with a fresh request ID, for the same revision
    # and values (settings v1). The organization's stored limit stays as it chose it; the server's lower one is in effect.
    request = dict(revision=moved["revision"], requestId=str(uuid4()), values=limit(45))
    confirmed = dict(request, requestId=str(uuid4()), confirmation=challenged(request, ["org-first"]))
    applied = api("PUT", SERVER, confirmed)
    assert applied == {"revision": moved["revision"] + 1, "values": dict(moved["values"], **limit(45))}, applied
    assert api("GET", SERVER) == applied
    assert api("GET", ORGANIZATION)["values"][RETENTION] == {"max": 50}, "the organization's stored limit was changed"
    chosen = account_status(account)["retentionDays"]
    assert days(account) == {"min": None, "max": 45, "minSource": None, "maxSource": "server", "value": min(chosen or 45, 45)}, days(account)
    assert home is None or days(home) == {"min": None, "max": 45, "minSource": None, "maxSource": "server", "value": 45}, days(home)
    # An organization below the server's limit keeps its own.
    assert api("GET", ORGANIZATION, **second)["values"][RETENTION] == {"max": 30}
    # A new organization limit has to be within the server's again.
    assert change(ORGANIZATION, limit(50), expected=409, **olivia) == {"code": "LIMIT_CONFLICT", "min": None, "max": 45}
    # Replay: the exact request, confirmation included, gets the stored answer, also from now on.
    assert api("PUT", SERVER, confirmed) == applied
    assert api("PUT", SERVER, dict(request, requestId=confirmed["requestId"]), expected=409) == {"code": "REQUEST_ID_REUSED"}
    assert api("PUT", SERVER, dict(confirmed, confirmation="0" * 64), expected=409) == {"code": "REQUEST_ID_REUSED"}
    assert api("PUT", SERVER, request, expected=409) == {"code": "STALE_REVISION"}, "the request that was only challenged was never recorded"
    assert api("PUT", SERVER, dict(confirmed, requestId=str(uuid4())), expected=409) == {"code": "STALE_REVISION"}
    assert api("GET", SERVER) == applied
    print("PASS with its confirmation, under a fresh request ID, the server limit was applied: a member of the affected organization has the server's limit in effect, the"
          " organization's stored limit is unchanged, and an exact retry got the stored answer")

    everything = {BLOCKED: None, RETENTION: None}
    assert change(ORGANIZATION, everything, **olivia)["values"] == {} and change(ORGANIZATION, everything, **second)["values"] == {}
    assert change(SERVER, everything)["values"] == {}

def levels_cleared():
    """Granted again: nothing changed meanwhile. Then every level is cleared, so that the phases after this one start without them."""
    state = load_state()
    assert api("GET", SERVER) == state["levels_server"] and api("GET", ORGANIZATION) == state["levels_organization"]
    everything = {BLOCKED: None, DOMAINS: None, RETENTION: None, NOTIFY: None}
    assert change(SERVER, everything)["values"] == {} and change(ORGANIZATION, everything)["values"] == {}
    assert change(ORGANIZATION, everything, **second)["values"] == {}
    values = api("GET", "/settings/effective")["values"]
    assert values[BLOCKED] == [{"value": "spam.test", "source": "personal"}] and values[DOMAINS] == [], values
    assert values[RETENTION]["byResource"][state["home"]] is None and values[RETENTION]["byResource"][state["account"]]["max"] is None, values
    print("PASS null cleared every setting of the server and of both organizations, and only the member's own choices remained")

def levels_applied():
    """0066 S-10: a changed setting applies to new requests and new background work within five seconds, at every level. For
    the background work that is the time until the synchronization is asked for: how long it then takes, with the move at
    the mail server, depends on the load of the machine, and Mail decides about the message only once.
    Each round names a new sender, so what an earlier round left can't pass for the change of this one."""
    account, limit = load_state()["account"], 5
    change(ORGANIZATION, {DOMAINS: ["example.test"]}, **olivia)
    levels = [("server", SERVER, {}), ("organization", ORGANIZATION, olivia), ("personal", MINE, {})]
    earlier = {path: api("GET", path, **who)["values"].get(BLOCKED) for _, path, who in levels}
    requests, steps = {}, {}
    for level, path, who in levels:
        sender, subject = f"{level}applied.test", f"Applied {level}"
        entry = {"value": sender, "source": level}
        # The message is at the mail server before the change, and Mail has not seen it yet: after the synchronization that
        # ends here the next one is due in a minute.
        settled(account)
        submit_raw(raw_message(subject, [f"Sender <a@{sender}>"]), "alice@example.test")
        wait(lambda: on_server("alice", {subject}), "the message at the server", interval=0.2)
        assert entry not in effective(BLOCKED) and find(account, subject) is None, "Mail took the message before the change"
        started = time.monotonic()
        change(path, {BLOCKED: (earlier[path] or []) + [sender]}, **who)
        assert entry in effective(BLOCKED), f"the first request after the change did not use it ({level})"
        requests[level] = time.monotonic() - started
        # The next step of the background work. Mail decides once about a message, so one that used the old lists would
        # leave it in Inbox for good.
        sync(account)
        steps[level] = time.monotonic() - started
        wait(lambda: on_server("alice", {subject}, "Junk"), f"a synchronization that uses the change ({level})", 180, interval=0.1)
        steps[f"{level}, moved"] = time.monotonic() - started
        # Removed again: for the next request and for the next mail.
        started = time.monotonic()
        change(path, {BLOCKED: earlier[path]}, **who)
        assert entry not in effective(BLOCKED), f"the first request after the removal still used the entry ({level})"
        requests[f"{level}, removed"] = time.monotonic() - started
        submit_raw(raw_message(f"{subject} no more", [f"Sender <a@{sender}>"]), "alice@example.test")
        wait(lambda: find(account, f"{subject} no more") or settled(account) and None, "mail from a sender who is no longer blocked", 120)
        assert f"{subject} no more" in folder_subjects("alice")
    print("     seconds from the start of the change:", {k: round(v, 2) for k, v in (requests | {f"{k}, synchronization": v for k, v in steps.items()}).items()})
    assert max(requests.values()) < limit, requests
    assert max(steps[level] for level, *_ in levels) < limit, steps
    assert change(ORGANIZATION, {DOMAINS: None}, **olivia)["values"] == {} and api("GET", SERVER)["values"] == {}
    print("PASS a sender blocked at the server, by the organization or by the member applied to the next request and to a synchronization"
          " asked for within five seconds, and so did the removal to the next request (0066 S-10)")


# ---- PRD 0067 B-9 and B-10: the administrator's check of a sender, and the member's view of who looked ----

def lookup_of(member):
    """The diagnostic test that the blocked senders declare (settings v1)."""
    return f"{diagnosis_of(member)}/test/{BLOCKED}"

def levels_lookup():
    """B-9: an administrator with the diagnosis permission asks where mail from a sender to a member's mailbox goes. B-10: each
    lookup is audited, and the member sees who looked. Runs after levels_shown: the server blocks serverblock.test and
    both.test, org-first blocks orgblock.test, and its mail domain is example.test."""
    started = time.time()
    field = next(field for field in declared() if field["id"] == BLOCKED)
    inside, outside = "lookup-olivia@example.test", "lookup-olivia@private.test"
    box, private = connect(inside, **olivia)["id"], connect(outside, **olivia)["id"]
    for mailbox in (box, private):
        settled(mailbox, other_actor)
    earlier = api("GET", "/settings/personal", **olivia)["values"].get(BLOCKED)
    before = {who: api("GET", "/settings/viewed", **member)["views"] for who, member in (("olivia", olivia), ("alice", {}))}
    there = api("GET", "/settings/viewed", **second)["views"]
    change("/settings/personal", {BLOCKED: ["Lookup.Test", "pest@lookup.test", "serverblock.test"]}, **olivia)
    looked = []
    def ask(mailbox, sender, name=None, member=other_actor, expected=200, **who):
        """One lookup, as Alice unless stated otherwise. The raw answer never holds message data, the mailbox or what was entered."""
        body = dict(inputs=dict(mailbox=mailbox, sender=sender))
        if name is not None:
            body["inputs"]["sender-name"] = name
        assert gw_test_inputs(field["test"], body) or not name.strip(), body
        text = api("POST", lookup_of(member), body, expected=expected, raw=True, **who).decode()
        if expected == 200 and member == other_actor:
            looked.append(expected)
        for hidden in ("SYNTHETIC", "invoice", "lookup-olivia", "bob@example.test", "Subject", "messageId", "preview", "recipients", box, private):
            assert hidden not in text, f"the lookup shows {hidden}: {text}"
        answer = json.loads(text)
        if expected == 200:
            assert gw_test_answer(field, answer), text
        return answer
    def blocked(mailbox, sender, **who):
        """A sender that is blocked: the entries, after which comes only that rules do not run."""
        answer = ask(mailbox, sender, **who)
        assert answer["result"] == "This sender is blocked: new mail is moved to Junk when it arrives. It is not refused.", answer
        assert answer["details"][-1] == {"text": "The member's rules do not run on mail from a blocked sender."}, answer
        entries = answer["details"][:-1]
        assert entries and all(set(entry) == {"text", "source", "since"} for entry in entries), answer
        return entries
    names = lambda entries: [(entry["source"], entry["text"].removeprefix("Blocked entry: ")) for entry in entries]
    import calendar
    when = lambda entry: calendar.timegm(time.strptime(entry["since"][:19], "%Y-%m-%dT%H:%M:%S"))

    # Mail from these senders is in the mailbox while the administrator asks.
    target = api("POST", "/folders", dict(account=box, name="Lookup target"), **olivia)
    other = api("POST", "/folders", dict(account=box, name="Lookup other"), **olivia)
    path = [f["path"] for f in api("GET", "/folders", params={"account": box}, **olivia)["items"] if f["id"] == target["id"]][0]
    def rules(*listed):
        revision = api("GET", "/rules", params={"account": box}, **olivia)["revision"]
        api("PUT", "/rules", dict(rules=[dict(id=str(uuid4()), name=name, matching=matching, conditions=[dict(field=f, op=o, value=v) for f, o, v in conditions],
            actions=actions) for name, matching, conditions, actions in listed]), params={"account": box}, headers={"If-Match": f'"{revision}"'}, **olivia)
    alice_is, bob_is, invoice = ("from", "is", "alice@example.test"), ("from", "is", "bob@example.test"), ("subject", "contains", "invoice")
    move, elsewhere = dict(folder=target["id"]), dict(folder=other["id"])
    rules(("Rule A", "any", [alice_is, invoice], move))
    long = "l" * 243 + "@serverblock.test"
    for subject, sender in (("SYNTHETIC-LOOKUP-SUBJECT invoice", "Alice <alice@example.test>"), ("SYNTHETIC-LOOKUP-SUBJECT pest", "Pest <pest@lookup.test>"),
                            ("SYNTHETIC-LOOKUP-SUBJECT server", "Server <a@serverblock.test>"), ("SYNTHETIC-LOOKUP-SUBJECT spaced", "<alice @ example.test>"),
                            ("SYNTHETIC-LOOKUP-SUBJECT long", f"<{long}>")):
        submit_raw(raw_message(subject, [sender], to=inside), inside)
    def arrived():
        settled(box, other_actor)
        junk = folder(box, role="junk", **olivia)
        return junk and {m["subject"] for m in all_pages({"folder": target["id"]}, **olivia)} == {"SYNTHETIC-LOOKUP-SUBJECT invoice", "SYNTHETIC-LOOKUP-SUBJECT spaced"} and \
            {m["subject"] for m in all_pages({"folder": junk["id"]}, **olivia)} == {"SYNTHETIC-LOOKUP-SUBJECT pest", "SYNTHETIC-LOOKUP-SUBJECT server", "SYNTHETIC-LOOKUP-SUBJECT long"}
    wait(arrived, "live mail to follow the rule and the blocked senders", 180)

    # Each matching entry with its level and when it was added.
    answer = blocked(inside, "Pest@Lookup.Test")
    assert names(answer) == [("personal", "lookup.test"), ("personal", "pest@lookup.test")], answer
    assert all(started - 5 <= when(entry) <= time.time() + 5 for entry in answer), (answer, started)
    answer = blocked(inside, "a@mail.serverblock.test")
    assert names(answer) == [("server", "serverblock.test"), ("personal", "serverblock.test")], answer
    assert when(answer[0]) < started <= when(answer[1]) + 5, answer
    # The check and live mail read an address alike: this one is in Junk too.
    assert names(blocked(inside, long)) == [("server", "serverblock.test"), ("personal", "serverblock.test")]
    assert names(blocked(inside, "b@orgblock.test")) == [("organization", "orgblock.test")]
    assert names(blocked(inside, "c@both.test")) == [("server", "both.test")]
    # B-4: in the member's private mailbox the lists above do not apply, and the answer does not name them.
    assert names(blocked(outside, "a@serverblock.test")) == [("personal", "serverblock.test")]
    no = {"result": "No blocked sender matches, and the member's rules do not move the message.", "details": []}
    answer = ask(outside, "b@orgblock.test")
    assert answer == no, answer
    # Another organization's entry, and a domain that only ends in the same text (B-1).
    for sender in ("d@second.test", "x@notlookup.test"):
        assert ask(outside, sender) == no
    print("PASS a lookup named each matching blocked entry with its level and when it was added, for the personal, organization and server"
          " levels and two at once; in a private mailbox only the personal entry; and for a blocked sender it said that rules do not run")

    # The rule check, with the cases the PRD requires. Live mail followed "Rule A" above, into the folder the lookup names.
    yes = lambda named: {"result": "No blocked sender matches, and the member's rules move the message.",
                         "details": [{"text": f"The rule “{named}” moves it to the folder “{path}”."}]}
    unknown = lambda rule, *missing: {"result": "No blocked sender matches. Whether the member's rules move the message can't be told from what was entered.",
                                      "details": [{"text": f"It depends on the rule “{rule}” and on the {' and the '.join(missing)}."}]}
    def check(expected, name="Alice"):
        answer = ask(inside, "Alice@Example.TEST", name)
        assert answer == expected, (answer, expected)
    check(yes("Rule A"))
    rules(("Rule A", "all", [alice_is, invoice], move)); check(unknown("Rule A", "subject"))
    rules(("Rule A", "all", [bob_is, invoice], move)); check(no)
    rules(("Rule A", "any", [bob_is, invoice], move)); check(unknown("Rule A", "subject"))
    rules(("Rule A", "all", [("from", "contains", "Alice Smith")], move))
    check(unknown("Rule A", "sender name"), None); check(unknown("Rule A", "sender name"), "  "); check(no); check(yes("Rule A"), "alice smith")
    rules(("Rule A", "all", [invoice], dict(star=True, stop=True)), ("Rule B", "all", [alice_is], move)); check(unknown("Rule A", "subject"))
    rules(("Rule A", "all", [alice_is], move), ("Rule B", "all", [invoice], elsewhere)); check(yes("Rule A"))
    rules(("Rule A", "all", [("to", "contains", "lookup"), invoice], move)); check(unknown("Rule A", "recipient", "subject"))
    # A blocked sender: the rules do not run, whatever they say.
    rules(("Rule A", "any", [("from", "contains", "pest")], move))
    assert names(blocked(inside, "pest@lookup.test", name="Pest")) == [("personal", "lookup.test"), ("personal", "pest@lookup.test")]
    # The private mailbox has no rules.
    assert ask(outside, "alice@example.test", "Alice") == no
    print("PASS without a blocked entry the lookup said whether the member's rules move the message: yes with the rule and the folder that live"
          " mail used, no, or can't tell with the rule and what is missing, in each case the PRD requires; the raw answers held no subject,"
          " recipient, mailbox or other message data while matching messages were in the mailbox")

    # Who may ask, and about whom. Every refusal is the same and comes before the request is looked at.
    asks = dict(mailbox=inside, sender="pest@lookup.test")
    good = dict(inputs=asks)
    refusals = [api("POST", lookup_of(other_actor), good, expected=403, **olivia), api("POST", lookup_of(alice_actor), good, expected=403, **olivia),
                api("POST", lookup_of(LOAD_ACTORS[0]), good, expected=403), api("POST", lookup_of(str(uuid4())), good, expected=403),
                api("POST", lookup_of(other_actor), good, expected=403, **second), api("POST", lookup_of(other_actor), dict(subject="x"), expected=403, **olivia),
                api("POST", lookup_of(other_actor), dict(subject="x"), expected=403, **second)]
    assert all(set(refusal) == {"code", "message", "requestId"} and refusal["code"] == "ACCESS_DENIED" and refusal["message"] == refusals[0]["message"]
               for refusal in refusals), refusals
    for malformed in ("not-a-member", other_actor.upper()):
        api("POST", lookup_of(malformed), good, expected=400)
    for bad in (dict(mailbox=inside), dict(sender="a@b.test"), dict(asks, subject="invoice"), dict(asks, recipient="x@example.test"), dict(asks, message=str(uuid4())),
                dict(asks, sender="no-address"), dict(asks, sender="a b@lookup.test"), dict(asks, mailbox="not a mailbox"), {**asks, "sender-name": "x" * 201},
                {**asks, "sender-name": "Alice\nBcc: x"}, dict(asks, senderName="Alice"), dict(asks, sender=["pest@lookup.test"]), dict(asks, member=alice_actor),
                dict(asks, organization="org-second"), {}):
        api("POST", lookup_of(other_actor), dict(inputs=bad), expected=400)
    for bad in (asks, {}, dict(good, member=alice_actor), dict(good, organization="org-second"), dict(inputs=[asks])):
        api("POST", lookup_of(other_actor), bad, expected=400)
    # Only the blocked senders declare a test. Without the permission every setting is refused alike.
    for setting in (DOMAINS, SIGNATURES, "org.fuzzypeanut.mail.other"):
        api("POST", f"{diagnosis_of(other_actor)}/test/{setting}", good, expected=404)
        assert api("POST", f"{diagnosis_of(other_actor)}/test/{setting}", good, expected=403, **olivia)["code"] == "ACCESS_DENIED"
    api("POST", diagnosis_of(other_actor) + "/sender", good, expected=404)
    api("GET", lookup_of(other_actor), expected=405)
    # Only a mailbox the member owns in this organization: not the administrator's own, and not one that does not exist.
    missing = [ask("alice@example.test", "x@spam.test"), ask("nobody@example.test", "x@spam.test")]
    assert missing[0] == missing[1] and missing[0]["result"] == "The member owns no mailbox with this address.", missing
    # The administrator's own mailbox, as its own member: the administrator's own list.
    assert names(blocked("alice@example.test", "x@spam.test", member=alice_actor)) == [("personal", "spam.test")]
    print("PASS a lookup was refused alike without the diagnosis permission, for a member of no or another organization and from another"
          " organization, before its body counted; it took no subject, recipient, message, member or organization in the body; and it said"
          " of any mailbox that the member does not own that there is none")

    # B-10: the member sees who looked and when, and nothing else; refused requests left no record.
    text = api("GET", "/settings/viewed", raw=True, **olivia).decode()
    views = json.loads(text)["views"][:len(json.loads(text)["views"]) - len(before["olivia"])]
    assert set(json.loads(text)) == {"views"} and all(set(view) == {"by", "at", "kind"} for view in views), text
    assert len(views) == len(looked) and {view["by"] for view in views} == {alice_actor} and {view["kind"] for view in views} == {"sender"}, (len(views), len(looked))
    assert [view["at"] for view in views] == sorted((view["at"] for view in views), reverse=True)
    for hidden in ("lookup", "pest", "serverblock", "example.test", "Rule", "SYNTHETIC"):
        assert hidden not in text, f"the member's view shows {hidden}"
    api("GET", diagnosis_of(other_actor))
    latest = api("GET", "/settings/viewed", **olivia)["views"][0]
    assert latest["kind"] == "settings" and latest["by"] == alice_actor, latest
    mine = api("GET", "/settings/viewed")["views"]
    assert len(mine) == len(before["alice"]) + 1 and mine[0]["by"] == alice_actor and mine[0]["kind"] == "sender", mine
    assert api("GET", "/settings/viewed", **second)["views"] == there, "a view in org-first shows in org-second"
    assert api("GET", "/settings/viewed", who=third_actor, expected=403)["code"] == "ACCESS_DENIED"
    api("POST", "/settings/viewed", {}, expected=405, **olivia)
    print("PASS the member saw each lookup and diagnosis of their settings with the administrator, the time and the kind, newest first, and"
          " nothing of what was asked; a refused request left no record; the administrator's own records and another organization's stayed apart")

    change("/settings/personal", {BLOCKED: earlier}, **olivia)
    for mailbox in (box, private):
        revision = [a for a in api("GET", "/accounts", **olivia)["items"] if a["id"] == mailbox][0]["revision"]
        api("DELETE", "/accounts", params={"id": mailbox}, headers={"If-Match": f'"{revision}"'}, **olivia)

def levels_lookup_unreadable():
    """The rules stored for Alice's mailbox can't be read (tests/run.sh): the check of a sender still answers for every sender."""
    ask = lambda sender: api("POST", lookup_of(alice_actor), dict(inputs=dict(mailbox="alice@example.test", sender=sender)))
    assert ask("x@spam.test")["details"][0]["text"] == "Blocked entry: spam.test"
    assert ask("someone@fine.test") == {"result": "No blocked sender matches. The member's rules were not checked.", "details": []}
    print("PASS with stored rules that can't be read, the check of a sender answered for a blocked and an unblocked sender alike and refused neither")

phases = dict(answering=answering, harness=harness, levels_lookup_unreadable=levels_lookup_unreadable, sharing=sharing, automation=automation, productivity=productivity, ui_seed=ui_seed, ui_verify=ui_verify, prepare=prepare, setup=setup, increment1=increment1, persisted=persisted, outage=outage, recovered=recovered,
              groups=groups, groups_unavailable=groups_unavailable, groups_withdrawn=groups_withdrawn,
              ambiguous=ambiguous, scheduling_ambiguous=scheduling_ambiguous, scheduling=scheduling,
              scheduling_cancel=scheduling_cancel, scheduling_failed=scheduling_failed, scheduling_persisted=scheduling_persisted, credentials=credentials,
              reconcile_folderless=reconcile_folderless, reconcile_unknown=reconcile_unknown, reconcile_unknown_missing=reconcile_unknown_missing,
              reconcile_resent=reconcile_resent, reconcile_relayed=reconcile_relayed, reconcile_relayed_missing=reconcile_relayed_missing,
              reconcile_offline_send=reconcile_offline_send, reconcile_refused=reconcile_refused,
              retry_failed=retry_failed, retry_unrecorded=retry_unrecorded, retry_locked=retry_locked, retry_delivered=retry_delivered,
              retry_found=retry_found, retry_interrupted=retry_interrupted, retry_recovered=retry_recovered,
              authority_table=authority_table, authority_withdrawn=authority_withdrawn, authority_stuck=authority_stuck,
              authority_waiting=authority_waiting, authority_revoked=authority_revoked, authority_expiring=authority_expiring, authority_passed=authority_passed, authority_resumed=authority_resumed, authority_renewed=authority_renewed,
              background_policies=background_policies, background_setup=background_setup, background_sends=background_sends, background_last=background_last,
              background_stall=background_stall, background_cut=background_cut, background_hosted=background_hosted,
              background_hosted_received=background_hosted_received, background_crowd=background_crowd, background_crowd_ids=background_crowd_ids, background_healthy=background_healthy,
              background_health=background_health, background_health_locked=background_health_locked, background_crowd_slow=background_crowd_slow,
              background_late_many=background_late_many, background_newer=background_newer, background_newer_request=background_newer_request, background_late=background_late, background_late_choice=background_late_choice,
              background_received=background_received, background_held=background_held, background_not_sent=background_not_sent, background_resume=background_resume,
              background_account_withdraw=background_account_withdraw, background_account_restore=background_account_restore, background_remove=background_remove,
              isolation_setup=isolation_setup, relay_state=relay_state, isolation_stalled=isolation_stalled, isolation_limits=isolation_limits, isolation_refused=isolation_refused,
              isolation_claims_send=isolation_claims_send, isolation_claims=isolation_claims, isolation_kill_send=isolation_kill_send,
              sync_crash_start=sync_crash_start, sync_crashed=sync_crashed, sync_request=sync_request, sync_kept=sync_kept, sync_lost=sync_lost,
              sync_taken_over=sync_taken_over, sync_move_start=sync_move_start, sync_move_lost=sync_move_lost, sync_move_finished=sync_move_finished, sync_move_revalidated=sync_move_revalidated, sync_twin_start=sync_twin_start, sync_twin_kept=sync_twin_kept, sync_crowd_start=sync_crowd_start, sync_crowd_kept=sync_crowd_kept, isolation_killed=isolation_killed, isolation_envelope=isolation_envelope, isolation_refused_late=isolation_refused_late, isolation_renew=isolation_renew, isolation_superseded_send=isolation_superseded_send,
              isolation_superseded_refuse=isolation_superseded_refuse, isolation_superseded=isolation_superseded,
              isolation_outage_send=isolation_outage_send, isolation_outage=isolation_outage, replicas_send=replicas_send, restarted=restarted, largest=largest, largest_due=largest_due,
              replicas_part=replicas_part, replicas_done=replicas_done, withdrawn=withdrawn, reinstated=reinstated, performance=performance,
              labels=labels, labels_verify=labels_verify, accounts_load=accounts_load,
              blocking=blocking, blocking_refused=blocking_refused, blocking_cut=blocking_cut, blocking_incomplete=blocking_incomplete,
              blocking_regained=blocking_regained, blocking_completed=blocking_completed, blocking_untargeted=blocking_untargeted, blocking_targeted=blocking_targeted,
              blocking_backlog=blocking_backlog, blocking_behind=blocking_behind, blocking_drained=blocking_drained, blocking_lost_send=blocking_lost_send,
              blocking_lost=blocking_lost, blocking_taken_over=blocking_taken_over, blocking_load=blocking_load, sync_followup=sync_followup, sync_stuck=sync_stuck,
              levels_refused=levels_refused, levels_single=levels_single, levels=levels, levels_blocking=levels_blocking, levels_shown=levels_shown, levels_limit=levels_limit, levels_lock=levels_lock,
              levels_inherited=levels_inherited, levels_personal=levels_personal, levels_confirm=levels_confirm, levels_conformance=levels_conformance, levels_references=levels_references, levels_references_groups=levels_references_groups, openapi_conflicts=openapi_conflicts,
              retention_race_setup=retention_race_setup, retention_race_member=retention_race_member, retention_race_limit=retention_race_limit,
              retention_race_check=retention_race_check, levels_race_setup=levels_race_setup, levels_race_send=levels_race_send, levels_race=levels_race,
              levels_lookup=levels_lookup, levels_diagnosis=levels_diagnosis, levels_unavailable=levels_unavailable, levels_available=levels_available,
              levels_withdrawn=levels_withdrawn, levels_cleared=levels_cleared,
              levels_applied=levels_applied)
if __name__ == "__main__":
    phases[sys.argv[1]]()
