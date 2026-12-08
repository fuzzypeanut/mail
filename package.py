"""Prepare the independently signed Mail archive from exact local build outputs.

Usage: package.py ROOT IMAGE@DIGEST FRONTEND_MAIN_JS TRUST_FILE [VERSION]
ROOT contains operator/, ca/<publisher key> and packages/ (staged blobs), as for Contacts."""
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

root, image, frontend, original_trust, *releases = sys.argv[1:]
version = releases[0] if releases else "1.0.0-dev.1"
root = Path(root)
operator = root / "operator"
private = Path(os.environ.get("FP_PUBLISHER_KEY", root / "ca" / "publisher.key"))
packages = root / "packages"
publisher = "org.example"
plugin = publisher + ".mail"
action = plugin + ".mailbox"
key_id = publisher + ".fixture-key"
here = Path(__file__).parent
os.umask(0o077)

def openssl(*args):
    return subprocess.check_output(["openssl", *map(str, args)])

def encoded(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")

def stage(content):
    digest = sha256(content).hexdigest()
    path = packages / digest
    if not path.exists():
        path.write_bytes(content)
        path.chmod(0o444)
    return "sha256:" + digest

public = openssl("pkey", "-in", private, "-pubout", "-outform", "DER")[-32:]
trust = json.loads(Path(original_trust).read_text())
entry = dict(publisher=publisher, namespace=publisher, status="active", public_key=encoded(public))
if trust.get(key_id) != entry:
    raise SystemExit("Existing publisher trust requires review.")
repository, digest = image.split("@")
if not (packages / digest.removeprefix("sha256:")).is_file():
    raise SystemExit("The exact OCI manifest is missing.")
health = dict(path="/health", timeoutSeconds=2, periodSeconds=10)
api = (here / "mail.openapi.json").read_bytes()
lookup = (here / "contact-suggestions.openapi.json").read_bytes()
scheduling = (here / "mail-scheduling.openapi.json").read_bytes()
files_resources = (here / "files-resources.openapi.json").read_bytes()
office_resources = (here / "office-resources.openapi.json").read_bytes()
manifest = {
    "schemaVersion": "1.0.0",
    "id": plugin,
    "name": "Mail",
    "description": "Read, write and organize email from your existing mail provider.",
    "publisher": publisher,
    "version": version,
    "license": "Apache-2.0",
    "category": "application",
    "platform": ">=1.0.0 <2.0.0",
    "sdks": {"rust": ">=0.1.0 <0.2.0", "typescript": ">=0.1.0 <0.2.0"},
    "dependencies": [],
    "capabilities": {"provided": [{
        # Scheduling delivery for a same-organization Calendar (prds/mail-calendar-delivery.md).
        "id": plugin + ".scheduling", "version": "1.0.0", "route": "mailbox",
        "contract": {"path": "/mail-scheduling.openapi.json", "digest": stage(scheduling)}
    }], "consumed": [{
        # Optional: recipient suggestions appear only when Contacts grants the lookup.
        "id": "org.example.contacts.lookup", "range": ">=1.0.0 <2.0.0", "optional": True,
        "contract": {"path": "/contact-suggestions.openapi.json", "digest": stage(lookup)}
    }, {
        # Optional: Attach from Files and Save to Files (prds/files-capabilities.md, flows 5 and 6).
        "id": "org.example.files.resources", "range": ">=1.0.0 <2.0.0", "optional": True,
        "contract": {"path": "/files-resources.openapi.json", "digest": stage(files_resources)}
    }] + [{
        # Optional: attach an exported copy of a native Office resource; one identifier per provider, one common interface.
        "id": f"org.example.{app}.resources", "range": ">=1.0.0 <2.0.0", "optional": True,
        "contract": {"path": "/office-resources.openapi.json", "digest": stage(office_resources)}
    } for app in ("documents", "spreadsheets", "presentations")]},
    "permissions": {"definitions": [{"id": action, "description": "Read, send and organize your own email accounts in this organization"}],
                    "requests": [{"id": action, "optional": False}]},
    "services": [{"id": "api", "image": {"repository": repository, "digest": digest}, "port": 8080,
                  "health": {"liveness": health, "readiness": health}, "resources": {"cpuMillis": 500, "memoryMiB": 256},
                  "storage": {"database": True}, "migration": {"targetRevision": "0007", "mode": "expand"},
                  # Operator-provisioned: the credential sealing key and the approved mail destinations.
                  "secretRefs": ["mail-credential-key"], "egressProfiles": ["mail-destinations"]}],
    "registrations": {"routes": [{"id": "mailbox", "prefix": "/api/v1/plugins/" + plugin, "service": "api",
                                   "methods": ["GET", "POST", "PUT", "DELETE"], "permission": action,
                                   "contract": {"path": "/mail.openapi.json", "digest": stage(api)}}],
                      "resourceTypes": []},
    "events": {"published": [], "subscribed": []},
    "upgrade": {"from": ">=1.0.0-dev.1 <2.0.0", "strategy": "compatible"},
    "integrity": {"keyId": key_id},
}
manifest["frontend"] = {"entrypoint": "/main.js", "mountApi": ">=1.0.0 <2.0.0",
                        "assets": [{"path": "/main.js", "digest": stage(Path(frontend).read_bytes())}]}
signed = root / "ca" / "mail-manifest.payload"
signed.write_bytes(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())
manifest["integrity"]["signature"] = encoded(openssl("pkeyutl", "-sign", "-rawin", "-inkey", private, "-in", signed))
(operator / "mail-manifest.json").write_text(json.dumps(manifest))
(operator / "mail-approval.json").write_text(json.dumps({"grants": [action], "frontend": True}))
print(f"Prepared {plugin} {version}")
