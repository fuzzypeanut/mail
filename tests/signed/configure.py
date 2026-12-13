"""Operator steps for the isolated signed Mail qualification. Synthetic keys, accounts and mail only.

Runs as root in a disposable container with the installation secrets at /owner.
  publisher                       create the fixture publisher key and Registry trust
  database                        create Mail database role passwords and the migration URL
  policy ORG ACTOR [ACTION...]    grant ACTOR the listed application actions in ORG
  workload PRINCIPAL HOST CANDIDATE IMAGE [AUTHORIZATION_ORIGIN]
                                  workload credentials, readiness trust and the Gateway route
  inputs SCOPE UID [secret|egress|world]
                                  application inputs; the optional fault omits or exposes one
  approvals NETWORK ORG [ORG...]  controller approval policy for Mail's secret and egress profile
  mailserver                      TLS key store for the synthetic mail server
  fixture-names                   add <name>.fp-fixture names to the PostgreSQL and Authorization
                                  certificates so K3s workloads reach them through fixture Services
"""
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

root = Path("/owner")
operator = root / "operator"
os.umask(0o077)
MAIL = "org.fuzzypeanut.mail"
MAIL_ACTION = MAIL + ".mailbox"
ROUTES = {MAIL_ACTION: (MAIL, "mailbox"), "org.fuzzypeanut.contacts.personal": ("org.fuzzypeanut.contacts", "personal"),
          "org.fuzzypeanut.files.workspace": ("org.fuzzypeanut.files", "workspace")}


def openssl(*args):
    return subprocess.run(["openssl", *map(str, args)], cwd=root, check=True, capture_output=True).stdout


def secure(path, value, mode=0o640, owner=-1):
    path.write_bytes(value if isinstance(value, bytes) else (value if isinstance(value, str) else json.dumps(value)).encode())
    os.chown(path, owner, 999)
    path.chmod(mode)


def encoded(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def certificate(name, hosts, directory, purpose="serverAuth"):
    names = ",".join(f"DNS:{host}" for host in hosts)
    (root / "ca" / f"{name}.ext").write_text(f"subjectAltName={names}\nextendedKeyUsage={purpose}\nbasicConstraints=critical,CA:FALSE\n")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={hosts[0][:60]}",
            "-keyout", directory / "tls.key", "-out", root / "ca" / f"{name}.csr")
    openssl("x509", "-req", "-in", root / "ca" / f"{name}.csr", "-CA", "ca/cert.crt", "-CAkey", "ca/private.key",
            "-CAcreateserial", "-days", "2", "-extfile", root / "ca" / f"{name}.ext", "-out", directory / "tls.crt")


command, *args = sys.argv[1:]
if command == "publisher":
    key = root / "ca" / "publisher.key"
    if not key.exists():
        openssl("genpkey", "-algorithm", "ED25519", "-out", key)
    # Contacts' package script signs with the same fixture publisher key under its historical name.
    shutil.copyfile(key, root / "ca" / "calendar-publisher.key")
    public = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
    secure(operator / "publisher-trust.json", {"org.fuzzypeanut.fixture-key": dict(
        publisher="org.fuzzypeanut", namespace="org.fuzzypeanut", status="active", public_key=encoded(public))})
    # Contacts' package script compares against this file name.
    shutil.copyfile(operator / "publisher-trust.json", operator / "calendar-trust.json")
elif command == "database":
    for role in ("migration", "runtime"):
        path = operator / f"mail-{role}-password"
        if not path.exists():
            secure(path, secrets.token_urlsafe(32))
    password = (operator / "mail-migration-password").read_text()
    secure(operator / "mail-url", f"postgresql://fp_mail_migration:{password}@postgres/fp_mail?sslrootcert=/bootstrap/ca.crt")
elif command == "policy":
    organization, actor, *actions = args
    ceiling_path = root / "authorization" / "ceiling.json"
    ceiling = json.loads(ceiling_path.read_text())
    ceiling["allow"] = list(dict.fromkeys(ceiling["allow"] + actions))
    secure(ceiling_path, ceiling)
    entitlements = [dict(actorId=actor, action=action, effect="allow", resource=dict(organizationId=organization,
        owner=ROUTES[action][0], type="platform.route", id=ROUTES[action][1], capabilityVersion="1.0.0")) for action in actions]
    secure(operator / f"policy-{organization}.json", dict(organization={"allow": actions}, groups={},
        members={actor: {"scopes": {"allow": actions}}}, entitlements=entitlements))
elif command == "workload":
    principal, host, candidate, image, *rest = args
    authorization = rest[0] if rest else "https://authorization:8443"
    database = rest[1] if len(rest) > 1 else "postgres"
    bundle = root / "workload-credentials" / principal
    bundle.mkdir(exist_ok=True)
    os.chown(bundle, -1, 999)
    bundle.chmod(0o750)
    extra = [f"{host}.fp-workloads.svc.cluster.local", f"{host}.fp-workloads.svc"]
    certificate("mail-workload", [host, *extra], bundle)
    openssl("genpkey", "-algorithm", "ED25519", "-outform", "DER", "-out", bundle / "readiness.pk8")
    shutil.copyfile(root / "development-ca.crt", bundle / "gateway-ca.crt")
    password = (operator / "mail-runtime-password").read_text()
    secure(bundle / "application.json", dict(databaseUrl=f"postgresql://fp_mail_runtime:{password}@{database}/fp_mail",
        authorizationOrigin=authorization, workloadIdentity=principal))
    for name in ("tls.key", "tls.crt", "readiness.pk8", "gateway-ca.crt"):
        os.chown(bundle / name, -1, 999)
        (bundle / name).chmod(0o640)
    public = openssl("pkey", "-inform", "DER", "-in", bundle / "readiness.pk8", "-pubout").decode()
    secure(operator / f"{principal}.pub", public)
    identity = root / "identity"
    secure(identity / f"{principal}.pub", public)
    trust = json.loads((identity / "trust.json").read_text())
    trust[principal] = {"public_key_file": f"/run/fp/{principal}.pub", "scopes": ["identity:workload-readiness"]}
    secure(identity / "trust.json", trust)
    app = root / "app"
    if not (app / "client.pem").exists():
        client = root / "ca" / "app-client"
        client.mkdir(exist_ok=True)
        certificate("app-client", ["owner-app-probe"], client, "clientAuth")
        secure(app / "client.pem", (client / "tls.crt").read_bytes() + (client / "tls.key").read_bytes())
    config = json.loads((app / "gateway.json").read_text())
    config["workloads"][principal] = dict(origin=f"https://{host}:8080", caFile="/run/fp/ca.crt",
        clientIdentityFile="/run/fp/client.pem", candidate=candidate, image=image)
    secure(app / "gateway.json", config)
elif command == "inputs":
    scope, uid, *options = args
    mail_host = next((o.split("=", 1)[1] for o in options if o.startswith("host=")), "mail")
    fault = [o for o in options if not o.startswith("host=")]
    directory = root / "application-inputs" / scope
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    # The controller (group 999) must traverse the operator root to inspect metadata.
    os.chown(directory.parent, int(uid), 999)
    directory.parent.chmod(0o750)
    os.chown(directory, int(uid), 999)
    directory.chmod(0o750)
    ca = (root / "development-ca.crt").read_text()
    endpoint = lambda host, port: dict(host=host, port=port, security="tls")
    destinations = dict(allowPublicHosts=False, providers=[dict(id="household", name="Household mail",
        imap=endpoint(mail_host, 3993), smtp=endpoint(mail_host, 3465), ca=ca, allowPrivate=True, domains=["example.test"])])
    files = {"secret.mail-credential-key": secrets.token_bytes(32), "egress.mail-destinations.json": json.dumps(destinations)}
    if fault == ["secret"]:
        del files["secret.mail-credential-key"]
    if fault == ["egress"]:
        del files["egress.mail-destinations.json"]
    for name, value in files.items():
        secure(directory / name, value, 0o444 if fault == ["world"] else 0o440, int(uid))
elif command == "approvals":
    network, *organizations = args
    secure(root / "controller" / "application-inputs.json", {
        "egressProfiles": {"mail-destinations": {"composeNetwork": network}},
        "approvals": [dict(organization=org, plugin=MAIL, secretRefs=["mail-credential-key"], egressProfiles=["mail-destinations"])
                      for org in organizations]})
elif command == "mailserver":
    directory = root / "mailserver"
    directory.mkdir(exist_ok=True)
    certificate("mailserver", ["mail", "mail.fp-fixture"], directory)
    openssl("pkcs12", "-export", "-in", directory / "tls.crt", "-inkey", directory / "tls.key", "-name", "greenmail",
            "-passout", "pass:fixture-keystore", "-out", directory / "mail.p12")
    for path in directory.iterdir():
        path.chmod(0o644)
    directory.chmod(0o755)
elif command == "fixture-names":
    for name in ("postgres", "authorization"):
        directory = root / name
        certificate(name, [name, f"{name}.fp-fixture"], directory)
        group = 999
        os.chown(directory / "tls.crt", -1, group)
        (directory / "tls.crt").chmod(0o640)
    # PostgreSQL accepts a key owned by its runtime UID with mode 0600.
    os.chown(root / "postgres" / "tls.key", 999, 999)
    (root / "postgres" / "tls.key").chmod(0o600)
    os.chown(root / "authorization" / "tls.key", -1, 999)
    (root / "authorization" / "tls.key").chmod(0o640)
else:
    raise SystemExit(__doc__)
