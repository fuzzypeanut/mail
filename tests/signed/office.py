"""Operator steps for the Office providers, the recipient directory and the two synthetic members of the isolated
signed Mail, Files and Office interoperability qualification. Synthetic keys, accounts and content only.

Runs as root in a disposable container with the installation secrets at /owner.
  broker                          Authorization's recipient-directory keys and the Identity trust for its projection
  database APP                    database role passwords and the migration URL (documents, spreadsheets, presentations)
  workload APP PRINCIPAL HOST CANDIDATE IMAGE ORG
                                  workload credentials, readiness and Audit writer trust, and the Gateway route
  directory ORG GROUP PRINCIPAL=PLUGIN:ROUTE:ACTION:TYPE ...
                                  recipient-directory, group-check and workload trust admissions for these workloads
  policy ORG OWNER MEMBER GROUP [withdrawn]
                                  both members may use every application; MEMBER (or - for none yet) belongs to
                                  GROUP unless withdrawn
  elsewhere ORG OWNER             a second organization holding only the owner and no applications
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
APPS = ("documents", "spreadsheets", "presentations")
ROUTES = {"org.fuzzypeanut.mail.mailbox": ("org.fuzzypeanut.mail", "mailbox"), "org.fuzzypeanut.files.workspace": ("org.fuzzypeanut.files", "workspace"),
          **{f"org.fuzzypeanut.{app}.personal": (f"org.fuzzypeanut.{app}", "personal") for app in APPS}}


def openssl(*args):
    return subprocess.run(["openssl", *map(str, args)], cwd=root, check=True, capture_output=True).stdout


def secure(path, value, mode=0o640, owner=-1):
    path.write_bytes(value if isinstance(value, bytes) else (value if isinstance(value, str) else json.dumps(value)).encode())
    os.chown(path, owner, 999)
    path.chmod(mode)


def certificate(name, hosts, directory):
    names = ",".join(f"DNS:{host}" for host in hosts)
    (root / "ca" / f"{name}.ext").write_text(f"subjectAltName={names}\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={hosts[0][:60]}",
            "-keyout", directory / "tls.key", "-out", root / "ca" / f"{name}.csr")
    openssl("x509", "-req", "-in", root / "ca" / f"{name}.csr", "-CA", "ca/cert.crt", "-CAkey", "ca/private.key",
            "-CAcreateserial", "-days", "2", "-extfile", root / "ca" / f"{name}.ext", "-out", directory / "tls.crt")


def route(organization, action):
    owner, ident = ROUTES[action]
    return dict(organizationId=organization, owner=owner, type="platform.route", id=ident, capabilityVersion="1.0.0")


def trust(service, principal, public, scope):
    secure(root / service / f"{principal}.pub", public)
    entries = json.loads((root / service / "trust.json").read_text())
    entries[principal] = {"public_key_file": f"/run/fp/{principal}.pub", "scopes": scope.split()}
    secure(root / service / "trust.json", entries)


command, *args = sys.argv[1:]
if command == "broker":
    key = root / "authorization" / "sharing-identity.key"
    if not key.exists():
        openssl("genpkey", "-algorithm", "ED25519", "-out", key)
        os.chown(key, -1, 999)
        key.chmod(0o640)
    public = openssl("pkey", "-in", key, "-pubout").decode()
    secure(operator / "fp.authorization.pub", public)
    secure(root / "identity" / "fp.authorization.pub", public)
    entries = json.loads((root / "identity" / "trust.json").read_text())
    # Authorization's projection proofs carry no key ID, so Identity verifies them with the entry's single key.
    entries["fp.authorization"] = {"public_key_file": "/run/fp/fp.authorization.pub", "scopes": ["identity:project-sharing-account-names"]}
    secure(root / "identity" / "trust.json", entries)
    cursor = root / "authorization" / "sharing-cursor.key"
    if not cursor.exists():
        secure(cursor, secrets.token_bytes(32))
    for name in ("sharing-admission.json", "group-admission.json"):
        if not (root / "authorization" / name).exists():
            secure(root / "authorization" / name, [])
elif command == "database":
    (app,) = args
    assert app in APPS, app
    for role in ("migration", "runtime"):
        path = operator / f"{app}-{role}-password"
        if not path.exists():
            secure(path, secrets.token_urlsafe(32))
    password = (operator / f"{app}-migration-password").read_text()
    secure(operator / f"{app}-url", f"postgresql://fp_{app}_migration:{password}@postgres/fp_{app}?sslrootcert=/bootstrap/ca.crt")
elif command == "workload":
    app, principal, host, candidate, image, organization = args
    assert app in APPS, app
    bundle = root / "workload-credentials" / principal
    bundle.mkdir(parents=True, exist_ok=True)
    os.chown(bundle, -1, 999)
    bundle.chmod(0o750)
    certificate(f"{app}-workload", [host], bundle)
    openssl("genpkey", "-algorithm", "ED25519", "-outform", "DER", "-out", bundle / "readiness.pk8")
    shutil.copyfile(root / "development-ca.crt", bundle / "gateway-ca.crt")
    # The Audit writer key exists only inside the workload's private configuration.
    audit_key = subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-outform", "DER"], check=True, capture_output=True).stdout
    audit_public = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout"], input=audit_key, check=True, capture_output=True).stdout.decode()
    password = (operator / f"{app}-runtime-password").read_text()
    secure(bundle / "application.json", dict(databaseUrl=f"postgresql://fp_{app}_runtime:{password}@postgres/fp_{app}",
        authorizationOrigin="https://authorization:8443", workloadIdentity=principal, organization=organization,
        audit=dict(origin="https://audit:8443", issuer=principal, key=base64.urlsafe_b64encode(audit_key).decode().rstrip("="))))
    for name in ("tls.key", "tls.crt", "readiness.pk8", "gateway-ca.crt"):
        os.chown(bundle / name, -1, 999)
        (bundle / name).chmod(0o640)
    public = openssl("pkey", "-inform", "DER", "-in", bundle / "readiness.pk8", "-pubout").decode()
    secure(operator / f"{principal}.pub", public)
    secure(operator / f"{principal}.audit.pub", audit_public)
    trust("audit", principal, audit_public, "audit:write")
    secure(root / "identity" / f"{principal}.pub", public)
    entries = json.loads((root / "identity" / "trust.json").read_text())
    entries[principal] = {"public_key_file": f"/run/fp/{principal}.pub", "scopes": ["identity:workload-readiness"]}
    secure(root / "identity" / "trust.json", entries)
    if not (root / "app" / "client.pem").exists():
        client = root / "ca" / "app-client"
        client.mkdir(exist_ok=True)
        (root / "ca" / "app-client.ext").write_text("subjectAltName=DNS:owner-app-probe\nextendedKeyUsage=clientAuth\nbasicConstraints=critical,CA:FALSE\n")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=owner-app-probe", "-keyout", client / "tls.key", "-out", root / "ca" / "app-client.csr")
        openssl("x509", "-req", "-in", root / "ca" / "app-client.csr", "-CA", "ca/cert.crt", "-CAkey", "ca/private.key", "-CAcreateserial",
                "-days", "2", "-extfile", root / "ca" / "app-client.ext", "-out", client / "tls.crt")
        secure(root / "app" / "client.pem", (client / "tls.crt").read_bytes() + (client / "tls.key").read_bytes())
    config = json.loads((root / "app" / "gateway.json").read_text())
    config["workloads"][principal] = dict(origin=f"https://{host}:8080", caFile="/run/fp/ca.crt",
        clientIdentityFile="/run/fp/client.pem", candidate=candidate, image=image)
    secure(root / "app" / "gateway.json", config)
elif command == "directory":
    organization, group, *entries = args
    sharing, checks = [], json.loads((root / "authorization" / "group-admission.json").read_text())
    for entry in entries:
        principal, spec = entry.split("=", 1)
        plugin, ident, action, resource_type = spec.split(":")
        assert ROUTES[action] == (plugin, ident), entry
        sharing.append(dict(issuer=principal, route=route(organization, action), action=action, resourceType=resource_type, groupIds=[group]))
        if not any(c["organizationId"] == organization and c["action"] == action for c in checks):
            checks.append(dict(organizationId=organization, action=action, resource=route(organization, action), groupIds=[group]))
        trust("authorization", principal, (operator / f"{principal}.pub").read_text(), "authorization:sharing-directory authorization:application-access")
    secure(root / "authorization" / "sharing-admission.json", sharing)
    secure(root / "authorization" / "group-admission.json", checks)
elif command == "policy":
    organization, owner, member, group, *mode = args
    actions = list(ROUTES)
    ceiling = json.loads((root / "authorization" / "ceiling.json").read_text())
    ceiling["allow"] = list(dict.fromkeys(ceiling["allow"] + actions))
    secure(root / "authorization" / "ceiling.json", ceiling)
    people = [owner] if member == "-" else [owner, member]
    members = {owner: {"scopes": {"allow": actions}}}
    if member != "-":
        members[member] = {"scopes": {"allow": actions}, "groupIds": [] if mode == ["withdrawn"] else [group]}
    entitlements = [dict(actorId=actor, action=action, effect="allow", resource=route(organization, action)) for actor in people for action in actions]
    suffix = "-withdrawn" if mode == ["withdrawn"] else ""
    secure(operator / f"policy-{organization}{suffix}.json", dict(organization={"allow": actions}, groups={group: {}}, members=members,
        entitlements=entitlements, sharing_directory={"visibleAccounts": people, "visibleGroups": {group: "Office team"}}))
elif command == "elsewhere":
    organization, owner = args
    action = "org.fuzzypeanut.files.workspace"
    secure(operator / f"policy-{organization}.json", dict(organization={"allow": [action]}, groups={}, members={owner: {"scopes": {"allow": [action]}}},
        entitlements=[dict(actorId=owner, action=action, effect="allow", resource=route(organization, action))]))
else:
    raise SystemExit(__doc__)
