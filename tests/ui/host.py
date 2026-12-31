"""Disposable mount host for browser verification of the Mail module.

It serves a page with the Shell's Content-Security-Policy and workspace structure, mounts the built
signed-entry bundle through the same mount-context contract, and forwards module API requests to the real
Mail service with synthetic Authorization proofs. It is a test fixture, not the signed Shell."""
import http.server
import json
import ssl
import sys
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import unquote_plus
from urllib.request import Request, urlopen

sys.path.insert(0, "/tests")
import mail  # noqa: E402

ROUTE = "/api/v1/plugins/org.fuzzypeanut.mail"
SHELL_CSP = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
DIST = Path("/dist")
DESIGN = Path("/design-system/src")
HERE = Path(__file__).parent
BINDINGS = {}

PAGE = """<!doctype html><html lang="en" data-theme="light" data-density="standard"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Mail · FuzzyPeanut fixture host</title>
<link rel="stylesheet" href="/tokens.css"></head><body>
<header class="fp-topbar"><span class="fp-brand">FuzzyPeanut</span><span class="fp-topbar-context">Mount-host fixture</span></header>
<div class="fp-workspace"><nav class="fp-sidebar" aria-label="Workspace"><span class="fp-nav-item" aria-current="page">Mail</span></nav>
<main class="fp-main fp-application-main" id="main"><section class="fp-app-workspace" aria-label="Mail"><div class="fp-app-root"><div class="fp-app-host"></div></div></section></main></div>
<script type="module" src="/host.js"></script></body></html>"""

# ---- TEST FIXTURE ONLY: in-memory Files (org.fuzzypeanut.files.resources) and Documents (common Office interface) ----
# Stand-ins for the real providers, following their published contracts, so the Mail module's optional
# interoperability can be verified in isolation. Signed qualification uses the real Files application.
import base64
import hashlib
import uuid

FILES_CHUNK = 4128768
ORG = "org-first"


def pattern(size, seed):
    block = hashlib.sha256(seed.encode()).digest() * 128
    return (block * (size // len(block) + 1))[:size]


def ref(provider, id_, revision=1):
    return {"provider": provider, "organization": ORG, "id": id_, "revision": revision}


class FilesFixture:
    def __init__(self):
        self.nodes = {}
        self.uploads = {}
        self.full = set()
        projects = self.add(None, "Projects", "folder")
        self.add(projects, "notes.txt", "file", b"Project notes\n")
        self.full.add(self.add(None, "Full", "folder"))
        self.add(None, "plan.txt", "file", b"The plan, version one.\n")
        self.add(None, "big.bin", "file", pattern(9_000_000, "big"))
        self.add(None, "revoked.pdf", "file", pattern(300_000, "revoked"), revoked=True)
        self.add(None, "huge.iso", "file", size=30 * 1024 * 1024)
        # Links carry Files' neutral aliases; Mail shows a title only when the provider resolves it for the member.
        self.add(None, "Linked document", "link", target=ref("org.fuzzypeanut.documents", "doc-1"))
        self.add(None, "Linked document (1)", "link", target=ref("org.fuzzypeanut.documents", "doc-withdrawn"))
        team = self.add(None, "Team share", "folder", access="viewer", shared=True)
        self.add(team, "handbook.txt", "file", b"Team handbook\n", access="viewer")
        self.add(None, "Team drop", "folder", access="editor", shared=True)

    def add(self, parent, name, kind, data=None, size=None, access="owner", shared=False, revoked=False, target=None):
        id_ = str(uuid.uuid4())
        self.nodes[id_] = dict(id=id_, parent=parent, name=name, kind=kind, data=data, size=len(data) if data is not None else size,
                               access=access, shared=shared, revoked=revoked, target=target)
        return id_

    def item(self, node):
        content = "application/octet-stream" if node["kind"] == "file" else None
        if node["name"].endswith(".txt"):
            content = "text/plain"
        return {"reference": ref("org.fuzzypeanut.files", node["id"]), "name": node["name"], "kind": node["kind"], "contentType": content,
                "size": node["size"] if node["kind"] == "file" else None, "revision": 1 if node["kind"] == "file" else None,
                "updatedAt": "2026-12-08T10:00:00Z", "access": node["access"], "target": node["target"], "source": None}

    def listing(self, query):
        parent, kinds = query.get("parent", "root"), query.get("kinds", "folder,file,link").split(",")
        if parent == "shared":
            rows, folder = [n for n in self.nodes.values() if n["shared"]], {"reference": None, "name": "Shared with me", "access": "viewer", "path": []}
        elif parent == "root":
            rows = [n for n in self.nodes.values() if n["parent"] is None and not n["shared"]]
            folder = {"reference": None, "name": "My files", "access": "owner", "path": []}
        else:
            node = self.nodes.get(parent)
            if not node or node["kind"] != "folder":
                return 404, {"code": "NOT_FOUND"}
            rows = [n for n in self.nodes.values() if n["parent"] == parent]
            folder = {"reference": ref("org.fuzzypeanut.files", parent), "name": node["name"], "access": node["access"], "path": []}
        rows = sorted((n for n in rows if n["kind"] in kinds), key=lambda n: (n["kind"] != "folder", n["name"].lower()))
        return 200, {"folder": folder, "items": [self.item(n) for n in rows], "nextCursor": None}

    def free(self, parent, name):
        taken = {n["name"].lower() for n in self.nodes.values() if n["parent"] == parent}
        stem, dot, ext = name.rpartition(".")
        for n in range(1000):
            candidate = name if n == 0 else (f"{stem} ({n}).{ext}" if dot and stem else f"{name} ({n})")
            if candidate.lower() not in taken:
                return candidate

    def handle(self, method, path, query, body):
        if method == "GET" and path == "/resources":
            return self.listing(query)
        if method == "GET" and path == "/resources/search":
            term = query.get("q", "").lower()
            hits = [dict(self.item(n), location="My files") for n in self.nodes.values() if n["kind"] != "folder" and term in n["name"].lower()]
            return 200, {"items": hits, "nextCursor": None}
        if method == "GET" and path == "/content/chunk":
            node = self.nodes.get(query.get("id", ""))
            if not node or node["kind"] != "file" or node["revoked"] or node["data"] is None:
                return 404, {"code": "NOT_FOUND"}
            data, seq = node["data"], int(query.get("seq", "0"))
            chunks = max(1, -(-len(data) // FILES_CHUNK))
            if seq >= chunks:
                return 404, {"code": "NOT_FOUND"}
            piece = data[seq * FILES_CHUNK:(seq + 1) * FILES_CHUNK]
            return 200, {"seq": seq, "chunks": chunks, "size": len(data), "data": base64.b64encode(piece).decode()}
        if method == "POST" and path == "/uploads":
            request = json.loads(body)
            parent = None if request["parent"] == "root" else request["parent"]
            folder = self.nodes.get(parent) if parent else None
            if parent and (not folder or folder["kind"] != "folder"):
                return 404, {"code": "NOT_FOUND"}
            if folder and folder["access"] == "viewer":
                return 403, {"code": "ACCESS_DENIED"}
            if parent in self.full:
                return 507, {"code": "QUOTA_EXCEEDED"}
            assert request["source"] == {"provider": "org.fuzzypeanut.mail", "label": "Mail attachment"}, request
            id_ = str(uuid.uuid4())
            self.uploads[id_] = dict(parent=parent, name=request["name"], size=request["size"], data=bytearray())
            return 201, {"id": id_, "parent": parent, "name": request["name"], "size": request["size"], "received": 0, "chunkSize": FILES_CHUNK}
        if path == "/upload" and method == "PUT":
            upload = self.uploads.get(query.get("id", ""))
            if not upload:
                return 404, {"code": "NOT_FOUND"}
            if int(query["offset"]) != len(upload["data"]) or hashlib.sha256(body).hexdigest() != query["sha256"] or len(body) > FILES_CHUNK:
                return 409, {"code": "OFFSET_MISMATCH"}
            upload["data"] += body
            return 200, {"received": len(upload["data"])}
        if path == "/upload" and method == "GET":
            upload = self.uploads.get(query.get("id", ""))
            return (200, {"received": len(upload["data"])}) if upload else (404, {"code": "NOT_FOUND"})
        if path == "/upload" and method == "DELETE":
            self.uploads.pop(query.get("id", ""), None)
            return 200, {}
        if method == "POST" and path == "/upload/complete":
            upload = self.uploads.pop(query.get("id", ""), None)
            if not upload or len(upload["data"]) != upload["size"]:
                return 409, {"code": "UPLOAD_INCOMPLETE"}
            name = self.free(upload["parent"], upload["name"])
            id_ = self.add(upload["parent"], name, "file", bytes(upload["data"]))
            return 201, {"id": id_, "name": name, "parent": upload["parent"]}
        return 404, {"code": "NOT_FOUND"}


# The real Documents provider exports only its editable native format (components/documents/backend/office.rs).
FPDOC = "application/vnd.fuzzypeanut.document+json"


class DocumentsFixture:
    def __init__(self):
        self.documents = {"doc-1": "Quarterly plan", "doc-2": "Board minutes", "doc-bad": "Damaged export", "doc-rich": "Discussed table"}
        self.exports = {}

    def handle(self, method, path, query, body):
        if method == "GET" and path == "/resources":
            term = query.get("q", "").lower()
            items = [{"reference": ref("org.fuzzypeanut.documents", id_), "title": title, "kind": "document", "updatedAt": "2026-12-08T09:00:00Z",
                      "access": "owner", "open": f"/d/{id_}"} for id_, title in self.documents.items() if term in title.lower()]
            return 200, {"items": items, "nextCursor": None}
        if method == "GET" and path == "/resources/resolve":
            id_ = query.get("id", "")
            if id_ not in self.documents:
                return 404, {"code": "NOT_FOUND"}
            return 200, {"reference": ref("org.fuzzypeanut.documents", id_), "title": self.documents[id_], "kind": "document",
                         "updatedAt": "2026-12-08T09:00:00Z", "access": "owner", "open": f"/d/{id_}"}
        if method == "GET" and path == "/resources/formats":
            native = {"contentType": FPDOC, "extension": ".fpdoc", "maxBytes": 8 * 1024 * 1024}
            return 200, {"import": [native], "export": [native]}
        if method == "POST" and path == "/exports":
            request = json.loads(body)
            title = self.documents.get(request["id"])
            if not title:
                return 404, {"code": "NOT_FOUND"}
            if request["contentType"] != FPDOC:
                return 415, {"code": "UNSUPPORTED_FORMAT"}
            # Spreadsheets and Presentations refuse a copy that would lose content.
            if request["id"] == "doc-rich":
                return 409, {"code": "EXPORT_UNSUPPORTED", "message": "Provider text"}
            data = pattern(5_000_000, request["id"] + request["contentType"])
            digest = hashlib.sha256(b"tampered" if request["id"] == "doc-bad" else data).hexdigest()
            id_ = str(uuid.uuid4())
            self.exports[id_] = data
            return 201, {"id": id_, "name": title + ".fpdoc", "size": len(data), "chunks": -(-len(data) // FILES_CHUNK), "sha256": digest}
        if method == "GET" and path == "/export/chunk":
            data, seq = self.exports.get(query.get("id", "")), int(query.get("seq", "0"))
            if data is None:
                return 404, {"code": "NOT_FOUND"}
            chunks = -(-len(data) // FILES_CHUNK)
            return 200, {"seq": seq, "chunks": chunks, "data": base64.b64encode(data[seq * FILES_CHUNK:(seq + 1) * FILES_CHUNK]).decode()}
        return 404, {"code": "NOT_FOUND"}


FIXTURES = {"org.fuzzypeanut.files": FilesFixture(), "org.fuzzypeanut.documents": DocumentsFixture()}


def tls():
    context = ssl.create_default_context(cafile=str(mail.root / "ca.crt"))
    context.load_cert_chain(mail.root / "tls.crt", mail.root / "tls.key")
    return context

class Host(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, status, body, content_type, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", SHELL_CSP)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def static(self):
        files = {"/": (PAGE.encode(), "text/html; charset=utf-8"),
                 "/host.js": ((HERE / "host.js").read_bytes(), "text/javascript; charset=utf-8"),
                 "/main.js": ((DIST / "main.js").read_bytes(), "text/javascript; charset=utf-8"),
                 "/tokens.css": ((DESIGN / "tokens.css").read_bytes(), "text/css; charset=utf-8"),
                 "/workspace.css": ((DESIGN / "workspace.css").read_bytes(), "text/css; charset=utf-8"),
                 "/public.css": ((DESIGN / "public.css").read_bytes(), "text/css; charset=utf-8"),
                 "/bindings.json": (json.dumps(BINDINGS).encode(), "application/json")}
        path = self.path.split("?")[0]
        if path in files:
            self.reply(200, *files[path])
            return True
        return False

    def proxy(self):
        if self.headers.get("X-FP-Organization") != "org-first":
            self.reply(400, b'{"code":"INVALID_REQUEST"}', "application/json")
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        # This host stands for both Gateways: a request for the server's or an organization's settings or for a diagnosis
        # gets the delegation of the administrative Gateway, every other the workspace Gateway's (mail.gateway_of). In an
        # installation the module is served by the workspace Gateway only; see VERIFICATION.md, "The administrative Gateway".
        path = self.path.removeprefix("/api/v1/plugins/org.fuzzypeanut.mail")
        context = tls()
        # Authorization takes a delegation for five seconds at most. As in mail.api, one whose signing took long is replaced.
        for _ in range(10):
            asked = int(time.time())
            headers = {"Authorization": "Bearer " + mail.token("org-first", mail.alice_actor, mail.gateway_of(path), mail.route_of(path))}
            if time.time() < asked + 2:
                break
        for name in ("Content-Type", "If-Match"):
            if self.headers.get(name):
                headers[name] = self.headers[name]
        target = "https://client:8080" + self.path
        try:
            answer = urlopen(Request(target, method=self.command, headers=headers, data=body), context=context, timeout=120)
        except HTTPError as error:
            answer = error
        with answer:
            data = answer.read()
            extra = {"ETag": answer.headers["ETag"]} if answer.headers.get("ETag") else {}
            self.reply(answer.status, data, answer.headers.get("Content-Type", "application/json"), extra)

    def fixture(self):
        """Serve a fixture provider route; returns False for anything else."""
        from urllib.parse import parse_qsl, urlsplit
        url = urlsplit(self.path)
        for plugin, fixture in FIXTURES.items():
            prefix = f"/api/v1/plugins/{plugin}"
            if url.path.startswith(prefix + "/"):
                if not any(k.startswith(plugin + ".") for k in BINDINGS):
                    self.reply(404, b'{"code":"NOT_FOUND"}', "application/json")
                    return True
                if self.headers.get("X-FP-Organization") != ORG:
                    self.reply(400, b'{"code":"INVALID_REQUEST"}', "application/json")
                    return True
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                status, payload = fixture.handle(self.command, url.path[len(prefix):], dict(parse_qsl(url.query)), body)
                self.reply(status, json.dumps(payload).encode(), "application/json")
                return True
        return False

    def do_GET(self):
        if self.fixture():
            return
        if self.path == "/fixture/files-state":
            files = FIXTURES["org.fuzzypeanut.files"]
            state = [dict(name=n["name"], parent=(files.nodes[n["parent"]]["name"] if n["parent"] else None), size=n["size"],
                          sha256=hashlib.sha256(n["data"]).hexdigest() if n["data"] is not None else None)
                     for n in files.nodes.values() if n["kind"] == "file"]
            self.reply(200, json.dumps({"files": state, "uploads": len(files.uploads)}).encode(), "application/json")
            return
        if self.path.startswith(ROUTE + "/"):
            self.proxy()
        elif self.path.startswith("/api/v1/plugins/org.fuzzypeanut.contacts/suggestions"):
            # Clearly identified fixture for the optional Contacts lookup capability.
            items = [{"contactId": "6f1d0a0e-0000-4000-8000-000000000001", "name": "Bob Example", "email": "bob@example.test"},
                     {"contactId": "6f1d0a0e-0000-4000-8000-000000000002", "name": "Carol Example", "email": "carol@example.test"}]
            query = unquote_plus(self.path.split("q=", 1)[-1]).lower()
            hits = [i for i in items if query in i["name"].lower() or query in i["email"]]
            self.reply(200, json.dumps({"items": hits}).encode(), "application/json")
        elif not self.static():
            self.reply(404, b"not found", "text/plain")

    def do_POST(self):
        if self.fixture():
            return
        if self.path == "/fixture/bindings":
            length = int(self.headers.get("Content-Length") or 0)
            BINDINGS.clear()
            BINDINGS.update(json.loads(self.rfile.read(length) or b"{}"))
            self.reply(204, b"", "text/plain")
        elif self.path == "/fixture/login":
            # TEST FIXTURE ONLY: add or delete a login on the test mail server, so that sending can be made to fail.
            length = int(self.headers.get("Content-Length") or 0)
            request = json.loads(self.rfile.read(length))
            if request["remove"]:
                mail.greenmail("DELETE", "/api/user/" + request["login"])
            else:
                mail.greenmail("POST", "/api/user", dict(email=request["login"], login=request["login"], password="synthetic"))
            self.reply(204, b"", "text/plain")
        elif self.path == "/fixture/deliver":
            # TEST FIXTURE ONLY: Bob sends Alice a new message through the test mail server's real SMTP.
            length = int(self.headers.get("Content-Length") or 0)
            request = json.loads(self.rfile.read(length))
            if request.get("folder"):
                # Filed by the server itself in the named folder, as a server's spam filter does (PRD 0093 E-12).
                connection = mail.imap_login("alice")
                connection.create(request["folder"])
                status, detail = connection.append(request["folder"], None, None, mail.message(request["subject"], body=request["body"]).as_bytes())
                assert status == "OK", detail
                connection.logout()
            elif request.get("from"):
                # With the given From fields, whatever the envelope says (PRD 0067: a block matches the address shown in From).
                mail.submit_raw(mail.raw_message(request["subject"], request["from"], body=request["body"]), "alice@example.test")
            else:
                mail.smtp_send("bob", mail.message(request["subject"], body=request["body"]))
            self.reply(204, b"", "text/plain")
        elif self.path == "/fixture/levels":
            # TEST FIXTURE ONLY: Alice, as administrator, sets the blocked senders of the server and of the organization and
            # the organization's mail domains through Mail's settings routes (PRD 0067). null clears a value.
            length = int(self.headers.get("Content-Length") or 0)
            request = json.loads(self.rfile.read(length))
            mail.change(mail.SERVER, {mail.BLOCKED: request["server"]})
            mail.change(mail.ORGANIZATION, {mail.BLOCKED: request["organization"], mail.DOMAINS: request["domains"]})
            self.reply(204, b"", "text/plain")
        else:
            self.proxy()

    def do_PUT(self):
        if not self.fixture():
            self.proxy()

    def do_DELETE(self):
        if not self.fixture():
            self.proxy()

http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Host).serve_forever()
