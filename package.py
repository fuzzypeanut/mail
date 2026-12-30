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
publisher = "org.fuzzypeanut"
plugin = publisher + ".mail"
action = plugin + ".mailbox"
routing = plugin + ".routing"
prefix = "/api/v1/plugins/" + plugin
key_id = os.environ.get("FP_PUBLISHER_KEY_ID", publisher + ".fixture-key")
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
submission = (here / "mail-submission.openapi.json").read_bytes()
# The platform's published file, byte for byte (platform contracts/services/interfaces.json).
receiver = (here / "fp.mail.receiver-1.0.0.openapi.json").read_bytes()
office_resources = (here / "office-resources.openapi.json").read_bytes()
# PRD 0067: every Mail setting with its levels and combining rule (platform contracts/settings and plugin-manifest.md).
# Public metadata only: a declaration holds no value and grants nothing. The service applies the same IDs and rules
# (src/settings.rs). Accounts, rules, signatures and templates stay Mail's own records, edited through Mail's API.
# A declaration with the personal level and without private, referenceType or perResource is one that a generic editor
# reads and writes through /settings/personal and /settings/effective: the service must serve every such setting there.
def setting(name, title, description, kind, levels=("personal",), **more):
    return {"id": f"{plugin}.{name}", "title": title, "description": description, "levels": list(levels), "type": kind, **more}

every_level = ("server", "organization", "personal")
# B-9: an administrator's check of a sender for one member, which the platform shows with the member's settings.
sender_test = {
    "title": "Check a sender",
    "description": "See whether new mail from a sender to one of the member's mailboxes is blocked or moved by a rule. "
                   "The check looks only at the blocked senders and the member's rules, never at a message.",
    "inputs": [{"id": "mailbox", "title": "The member's mailbox address", "maxLength": 254},
               {"id": "sender", "title": "Sender's address", "maxLength": 320},
               {"id": "sender-name", "title": "Sender's name", "maxLength": 200, "optional": True}],
}
settings = [
    setting("blocked-senders", "Blocked senders", "Addresses and domains whose new mail is moved to Junk. The lists of all levels add together. "
            "The server and organization lists apply only to mailboxes in the mail domains: if no mail domain is set, they have no effect.",
            "list", every_level, rule="merge", test=sender_test),
    setting("domains", "Mail domains", "The domains whose mailboxes the server and organization blocked senders apply to. "
            "If no mail domain is set at either level, those lists have no effect.",
            "list", ("server", "organization"), rule="merge"),
    setting("retention-days", "Days to keep downloaded content",
            "The most days Mail keeps downloaded message content for each account. Mail never removes it from the mail server.",
            "number", every_level, rule="limit", perResource=plugin + ".account"),
    setting("notifications", "New-mail notifications", "Show a notification when new mail arrives.", "boolean", every_level, rule="override"),
    setting("mark-read", "Mark as read", "Mark a message as read when it is opened.", "boolean"),
    setting("advance-after-action", "Next message after an action", "Open the next message after archiving, moving or deleting one.", "boolean"),
    setting("undo-seconds", "Undo time", "Seconds during which sending or an action can be undone.", "number"),
    setting("keyboard-shortcuts", "Keyboard shortcuts", "Use shortcuts of a single key, such as e to archive a message.", "boolean"),
    setting("default-account", "Default account", "The account that new messages are written from.", "text", referenceType=plugin + ".account"),
    setting("rules", "Rules", "The rules for new mail in each account, in the order they are applied.", "list",
            referenceType=plugin + ".rule", perResource=plugin + ".account"),
    setting("signatures", "Signatures", "The member's signatures.", "list", referenceType=plugin + ".signature", private=True),
    setting("templates", "Templates", "The member's reusable message templates.", "list", referenceType=plugin + ".template", private=True),
]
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
    "sdks": {"rust": ">=0.1.2 <0.2.0", "typescript": ">=0.1.0 <0.2.0"},
    "dependencies": [],
    "capabilities": {"provided": [{
        # Scheduling delivery for a same-organization Calendar (prds/mail-calendar-delivery.md).
        "id": plugin + ".scheduling", "version": "1.0.0", "route": "mailbox",
        "contract": {"path": "/mail-scheduling.openapi.json", "digest": stage(scheduling)}
    }, {
        # PRD 0099: an application sends from an address of the organization, by a grant that an administrator confirmed.
        "id": plugin + ".submission", "version": "1.0.0", "route": "application-mail",
        "contract": {"path": "/mail-submission.openapi.json", "digest": stage(submission)}
    }], "consumed": [{
        # PRD 0099: every application that takes mail. It reads the parts of a message on the return route.
        "id": "fp.mail.receiver", "range": ">=1.0.0 <2.0.0", "optional": True, "providers": "many", "returnRoute": "receiver",
        "contract": {"path": "/fp.mail.receiver-1.0.0.openapi.json", "digest": stage(receiver)}
    }, {
        # Optional: recipient suggestions appear only when Contacts grants the lookup.
        "id": "org.fuzzypeanut.contacts.lookup", "range": ">=1.0.0 <2.0.0", "optional": True,
        "contract": {"path": "/contact-suggestions.openapi.json", "digest": stage(lookup)}
    }, {
        # Optional: Attach from Files and Save to Files (prds/files-capabilities.md, flows 5 and 6).
        "id": "org.fuzzypeanut.files.resources", "range": ">=1.0.0 <2.0.0", "optional": True,
        "contract": {"path": "/files-resources.openapi.json", "digest": stage(files_resources)}
    }] + [{
        # Optional: attach an exported copy of a native Office resource; one identifier per provider, one common interface.
        "id": f"org.fuzzypeanut.{app}.resources", "range": ">=1.0.0 <2.0.0", "optional": True,
        "contract": {"path": "/office-resources.openapi.json", "digest": stage(office_resources)}
    } for app in ("documents", "spreadsheets", "presentations")]},
    "permissions": {"definitions": [{"id": action, "description": "Read, send and organize your own email accounts in this organization"},
                                    {"id": routing, "description": "Connect mailboxes of the organization to applications, and decide about messages that could not be delivered"}],
                    # Optional: an installation gives it only to the group that the administrator names.
                    "requests": [{"id": action, "optional": False}, {"id": routing, "optional": True}]},
    "services": [{"id": "api", "image": {"repository": repository, "digest": digest}, "port": 8080,
                  "health": {"liveness": health, "readiness": health}, "resources": {"cpuMillis": 500, "memoryMiB": 256},
                  "storage": {"database": True}, "migration": {"targetRevision": "0024", "mode": "expand"},
                  # The credential sealing key is generated by the platform once and kept across upgrades; the
                  # approved mail destinations are the operator's.
                  "secretRefs": ["mail-credential-key"], "generatedSecrets": ["mail-credential-key"],
                  "egressProfiles": ["mail-destinations"]}],
    "registrations": {"routes": [{"id": "mailbox", "prefix": prefix, "service": "api",
                                   "methods": ["GET", "POST", "PUT", "DELETE"], "permission": action,
                                   "contract": {"path": "/mail.openapi.json", "digest": stage(api)}},
                                  # PRD 0099. Longer prefixes with a permission of their own, so never the members' access.
                                  {"id": "routing", "prefix": prefix + "/routing", "service": "api",
                                   "methods": ["GET", "POST", "PUT", "DELETE"], "permission": routing,
                                   "contract": {"path": "/mail.openapi.json", "digest": stage(api)}},
                                  {"id": "application-mail", "prefix": prefix + "/application-mail", "service": "api",
                                   "methods": ["GET", "POST", "PUT"], "permission": routing,
                                   "contract": {"path": "/mail-submission.openapi.json", "digest": stage(submission)}},
                                  {"id": "receiver", "prefix": prefix + "/receiver", "service": "api",
                                   "methods": ["GET"], "permission": routing,
                                   "contract": {"path": "/fp.mail.receiver-1.0.0.openapi.json", "digest": stage(receiver)}}],
                      "resourceTypes": [],
                      # PRD 0042: Compose email on the Contacts contact view, authorized by the mailbox route.
                      "contributions": [{"id": "compose-email", "point": "org.fuzzypeanut.contacts.contact-actions",
                                         "version": "1.0.0", "handler": "compose-email", "label": "Compose email",
                                         "order": 200, "permission": action, "context": ["email", "displayName"]}]},
    "events": {"published": [], "subscribed": []},
    "settings": settings,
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
