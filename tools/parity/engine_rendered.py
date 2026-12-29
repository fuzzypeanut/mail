"""PRD 0093 E-4, second half: the identifiers a rendered Engine A configuration sets.

Reads a rendered revision tree (postfix/, dovecot/, rspamd/) in each program's own syntax and returns every
identifier it sets or names as a value, as (product, kind, id, where). The reader is strict: it knows only the
shapes the Engine A template writes, and a line, a file or a value it can not read exactly is an error, never
skipped. An identifier that is not in parity/inventory under any kind it could have is an error too.

What counts as an identifier is what the inventory has a kind for. A word the inventory has no kind for is held to
a closed set below (CLOSED), so that it can not vary with a setting: the commands and tests of a script, the
variables of the three programs, and the keywords of a value such as "yes" or "encrypt".

The reader also refuses, in the rendered text itself: a network listener at or below port 1023, a Postfix service
in a chroot or a table that needs compiling, a script that uses an extension it does not require, a Rspamd
section for a module the allow-list says is off, a key or certificate read from anywhere but the operator secrets
the deployment definitions mount (never from the revision), a Dovecot service started by anything but the image's
loader and that service's own program, and a score that is not one symbol's weight in the group the pinned program
keeps that symbol in.

Standard library only.
"""
import pathlib
import re

DOMAIN = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"
HOST = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*"
ADDRESS = r"[a-z0-9._+-]+@" + DOMAIN
KEY = r"[a-z0-9._+@-]+"
# The address a mailbox is delivered under (PRD 0093, piece 8c-21): its identifier at the domain that is nobody's.
INTERNAL_DOMAIN = "mailbox.invalid"
# What the postmaster of the server's name is renamed to when that name is hosted and has no such mailbox: discarded.
NOBODY = "discarded@mailbox.invalid"
INTERNAL = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@mailbox\.invalid"
# The same mailbox as the sender of what it sent (piece 8c-31): never a name a recipient has.
SENDER_DOMAIN = "sender.mailbox.invalid"
SENDER = INTERNAL.replace("@", r"@sender\.")
# The headers whose addresses the transport writes anew as a message leaves.
ADDRESSED = ("Apparently-To|Cc|Disposition-Notification-To|Errors-To|From|Mail-Followup-To|Reply-To|"
             "Resent-(Cc|From|Reply-To|Sender|To)|Return-Receipt-To|Sender|To")
# The internal domain in a header, with what Postfix takes out of an address between its signs.
NAMED = r'([\\"[:space:]]|\(.*\))*'.join(sign if sign != "." else "[.]" for sign in INTERNAL_DOMAIN)
# An identifier at the internal domain of a recipient or a sender, as the tables for the transport's own notices name it.
NAMES_MAILBOX = r"[0-9a-f-]{36}@(sender[.])?mailbox[.]invalid"
ONE_NAME = r"^(.*)[0-9a-f-]{36}(@(sender[.])?mailbox[.]invalid.*)$"
TWO_NAMES = r"^(.*)[0-9a-f-]{36}(@(sender[.])?mailbox[.]invalid.*)[0-9a-f-]{36}(@(sender[.])?mailbox[.]invalid.*)$"
# The first rules of every list a recipient is judged by: the internal form is nobody's sender and nobody's recipient.
CLOSED_FIRST = ("check_sender_access texthash:$config_directory/closed_addresses, "
                "check_recipient_access texthash:$config_directory/closed_addresses, ")


def internal(name):
    """At or below the internal domain, or an address there."""
    return name == INTERNAL_DOMAIN or name.endswith("." + INTERNAL_DOMAIN) or name.endswith("@" + INTERNAL_DOMAIN)

# Words the inventory has no kind for, each held to exactly what the template writes.
CLOSED = {
    "postfix variable": {"$config_directory"},
    "dovecot variable": {"%{user | lower}", "%{user}", "%{user | domain}"},
    "rspamd variable": {"$PLUGINSDIR"},
    # The three lines of the header table: every copy of the filter's spam header that a sender wrote is taken out, and a
    # message whose header names an internal address, however it is written, is refused.
    "postfix header check": ["/^X-Spam[[:space:]]*:/ IGNORE",
                             f"/^({ADDRESSED})[[:space:]]*:[^@%]*[@%].*{NAMED}/ REJECT 5.7.1 No such address", f"/^({ADDRESSED})[[:space:]]*:.*{NAMED}.*!/ REJECT 5.7.1 No such address"],
    # The transport's own notices go through a cleanup service of their own, which takes the identifiers of mailboxes out:
    # the one service that Postfix does not ship, the overrides of the services concerned, and the two tables.
    "postfix returns service": "returns unix n - n - 0 cleanup",
    "postfix notice services": {
        **{name: ["  -o { internal_mail_filter_classes = bounce }", "  -o { cleanup_service_name = returns }"] for name in ("bounce", "defer", "trace")},
        "returns": ["  -o { header_checks = }", "  -o { non_smtpd_milters = }", "  -o { body_checks = regexp:$config_directory/return_checks }"]},
    "postfix returns table": [f"if /{NAMES_MAILBOX}/", "/^[[:space:]]/ IGNORE", f"/{NAMES_MAILBOX}.*{NAMES_MAILBOX}.*{NAMES_MAILBOX}/ IGNORE",
                              f"/{TWO_NAMES}/ REPLACE $" "{1}mailbox$" "{2}mailbox$" "{4}", f"/{ONE_NAME}/ REPLACE $" "{1}mailbox$" "{2}", "endif"],
    "postfix store replies": [f"/{TWO_NAMES}/ $" "{1}mailbox$" "{2}mailbox$" "{4}", f"/{ONE_NAME}/ $" "{1}mailbox$" "{2}"],
    # The two ends the template gives mail for the server itself, with the program of each: a name of the server is
    # refused, and the postmaster of one is discarded with this in the log (PRD 0093, piece 8c-12).
    "postfix own address": {"error:5.1.1 this server has no local mailboxes": "error",
                            "discard:mail for the postmaster of this server has no mailbox yet and is discarded": "discard"},
    # The two lines of the table that closes the internal form of an address to senders and recipients.
    "postfix closed address": ["mailbox.invalid 550 5.1.1 No such address", "sender.mailbox.invalid 550 5.1.1 No such address"],
    # Core Sieve (RFC 5228) and the words of the three extensions, with the extension that brings each.
    "sieve word": {"require": None, "if": None, "anyof": None, "allof": None, "not": None, "stop": None, "address": None, "header": None, "exists": None,
                   ":is": None, ":matches": None, ":contains": None, ":all": None, ":domain": None, ":localpart": None, "fileinto": "fileinto", ":create": "mailbox",
                   "addflag": "imap4flags", "hasflag": "imap4flags"},
}
# Where a private key or a certificate may be read from: the read-only operator secrets of deploy/engine-a/hardening.json.
# A revision holds no key, so no setting may name a path inside it for one.
SECRET_VALUES = {
    ("postfix", "smtpd_tls_chain_files"): r"/secrets/tls/key\.pem, /secrets/tls/cert\.pem",
    ("dovecot", "ssl_server_key_file"): r"/secrets/tls/key\.pem",
    ("dovecot", "ssl_server_cert_file"): r"/secrets/tls/cert\.pem",
    ("rspamd", "dkim_signing.path"): r'"/secrets/dkim/[a-z0-9]([a-z0-9-]*[a-z0-9])?\.key"',
}
# A Dovecot service may be started through the dynamic loader of the pinned image, with its own program and nothing else.
DOVECOT_EXECUTABLE = "/lib64/ld-linux-x86-64.so.2 /dovecot/libexec/dovecot/"


def one_address(value):
    """One IPv4 address, or one IPv6 address in brackets as Postfix writes it in a list."""
    import ipaddress
    try:
        if value.startswith("[") and value.endswith("]"):
            return isinstance(ipaddress.ip_address(value[1:-1]), ipaddress.IPv6Address)
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address) and re.fullmatch(r"[0-9.]+", value) is not None
    except ValueError:
        return False


def secret_value(found, product, name, value, where):
    """True when the setting is one that names a key. Any other setting that mentions a key path is an error."""
    pattern = SECRET_VALUES.get((product, name))
    if pattern is not None:
        if not re.fullmatch(pattern, value):
            found.error(where, f"{name} reads a key from {value!r}, which is not the operator secret the definitions mount")
        return True
    if re.search(r"/secrets\b|\.pem\b|\.key\b|/revision/(?!current/)", value):
        found.error(where, f"{name} names a key or a path beside the revision: {value!r}")
    return False


# The end of what waits for a mailbox or from a sender of a domain that is moved: it stays in the queue.
MOVING = "retry:4.2.1 mail of this domain waits while the domain is moved"
# Postfix parameters whose value is a lookup table, a list of restrictions, or another identifier of the inventory.
POSTFIX_TABLES = {"virtual_alias_domains": "domains", "virtual_alias_maps": "aliases", "virtual_mailbox_maps": "mailboxes", "smtpd_sender_login_maps": "plain",
                  "sender_canonical_maps": "identities", "smtp_generic_maps": "senders", "lmtp_generic_maps": "senders", "sender_dependent_default_transport_maps": "routes"}
# Mail to another server whose sender's mailbox is gone.
NO_SENDER = "error:5.1.8 the mailbox that sent this message no longer exists"
POSTFIX_FILTERS = {"smtpd_milters", "non_smtpd_milters"}
# Dovecot settings whose value names identifiers of the inventory, with their kind.
DOVECOT_VALUES = {"passdb_driver": "passdb-driver", "userdb_driver": "userdb-driver", "mail_driver": "mail-storage-driver",
                  "auth_mechanisms": "sasl-mechanism", "protocols": "program", "sieve_extensions": "sieve-extension",
                  "sieve_plugins": "plugin", "mail_plugins": "plugin"}
# Dovecot sections whose label is itself an identifier of the inventory.
DOVECOT_LABELS = {"service": "program", "protocol": "program"}


class Found:
    def __init__(self, inventory):
        self.known = {(product, item.get("kind"), item.get("id")) for product, inv in inventory.items()
                      for item in inv.get("items", []) if isinstance(item, dict)}
        self.items = []
        self.errors = []

    def use(self, product, kind, ident, where):
        if (product, kind, ident) not in self.known:
            self.error(where, f"sets or names {product}:{kind}:{ident}, which is not in parity/inventory")
        self.items.append((product, kind, ident, where))

    def first(self, product, candidates, where):
        """The first (kind, id) of the candidates that the inventory holds."""
        for kind, ident in candidates:
            if (product, kind, ident) in self.known:
                self.items.append((product, kind, ident, where))
                return kind, ident
        names = " or ".join(f"{product}:{kind}:{ident}" for kind, ident in candidates)
        self.error(where, f"sets {names}, which is not in parity/inventory")
        return None

    def error(self, where, message):
        self.errors.append(f"{where}: {message}")


def lines_of(path, found, where):
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        found.error(where, "is not UTF-8 text")
        return []
    if text and not text.endswith("\n"):
        found.error(where, "does not end with a line end")
    if "\r" in text or "\0" in text:
        found.error(where, "holds a carriage return or a NUL")
    return text.split("\n")[:-1] if text else []


# ---------------------------------------------------------------- Postfix

def postfix_value(found, name, value, where, tables):
    """The identifiers in the value of a main.cf parameter or a master.cf override."""
    for variable in re.findall(r"\$[A-Za-z_{(][A-Za-z0-9_})]*", value):
        if variable not in CLOSED["postfix variable"]:
            found.error(where, f"{name} uses the variable {variable}")
        else:
            found.use("postfix", "parameter", variable[1:], where)

    def table(spec):
        match = re.fullmatch(r"([a-z]+):\$config_directory/([a-z_]+)", spec)
        if not match:
            found.error(where, f"{name} names a table the reader does not know: {spec!r}")
            return None
        found.use("postfix", "lookup-table-type", match.group(1), where)
        return match.group(2)

    if secret_value(found, "postfix", name, value, where):
        pass
    elif name in POSTFIX_TABLES:
        if where.startswith("postfix/master.cf"):
            found.error(where, f"{name} is set for one service: what an address is renamed to is the same for all")
        if name == "virtual_alias_domains":
            # The hosted domains, and before them the one of the senders, which is never in the table.
            if not value.startswith(SENDER_DOMAIN + ", "):
                found.error(where, f"{name} does not begin with the domain of the senders: {value!r}")
            value = value.removeprefix(SENDER_DOMAIN + ", ")
        named = table(value)
        if tables.get(named, POSTFIX_TABLES[name]) != POSTFIX_TABLES[name] and POSTFIX_TABLES[name] in ("aliases", "identities", "senders", "routes"):
            found.error(where, f"{name} reads the table {named} as two kinds of table")
        tables[named] = POSTFIX_TABLES[name]
    elif name == "sender_canonical_classes":
        # The envelope only: what a member wrote in the message is not rewritten.
        if value != "envelope_sender":
            found.error(where, f"{name} is not the envelope sender alone: {value!r}")
    elif name == "virtual_mailbox_domains":
        # Fixed text: the one domain that is delivered to the store is the internal one, which Mail never hosts.
        if value != INTERNAL_DOMAIN:
            found.error(where, f"{name} is not the internal domain the template writes: {value!r}")
    elif name == "header_checks":
        tables[table(value)] = "headers"
    elif name == "nested_header_checks":
        # Nothing: the header table is for the message's own headers, never another table for those inside it.
        if value:
            found.error(where, f"{name} is not empty: {value!r}")
    elif name in ("body_checks", "cleanup_service_name", "internal_mail_filter_classes"):
        # Read with the services of the transport's own notices, and set nowhere else: no other message is changed.
        found.error(where, f"{name} is set for other mail than the transport's own notices")
    elif name == "lmtp_reply_filter":
        tables[table(value)] = "replies"
    elif name == "transport_maps":
        tables[table(value)] = "own"
    elif name == "smtpd_client_event_limit_exceptions":
        # Nothing, or the one address of Mail's own client: never a network, a name, a table or a variable.
        if value and not one_address(value):
            found.error(where, f"{name} is not empty or one address: {value!r}")
    elif name == "lmtp_destination_concurrency_limit":
        # More, and the store defers a burst for one mailbox (its own limit is 10 for a user); none is no limit.
        if not re.fullmatch("[1-9]", value):
            found.error(where, f"{name} is not under the store's limit of 10: {value!r}")
    elif name == "local_transport":
        # One fixed refusal: a setting can not turn the local class into a way out.
        if CLOSED["postfix own address"].get(value) == "error":
            found.use("postfix", "daemon-program", "error", where)
        else:
            found.error(where, f"{name} is not the refusal the template writes: {value!r}")
    elif name.endswith("_restrictions"):
        if name == "smtpd_recipient_restrictions" and not value.startswith(CLOSED_FIRST):
            found.error(where, f"{name} does not begin by refusing the internal form of an address")
        for element in [part.strip() for part in value.split(",")]:
            words = element.split(" ")
            found.use("postfix", "restriction-name", words[0], where)
            if re.fullmatch(r"check_[a-z_]+_access", words[0]) and len(words) == 2:
                named = table(words[1])
                # One table is two things at most once: the closed table is never also a table of deferrals.
                kind = "closed" if named == "closed_addresses" else "access"
                if tables.get(named, kind) != kind:
                    found.error(where, f"{name} reads the table {named} as two kinds of table")
                tables[named] = kind
            elif len(words) != 1:
                found.error(where, f"{name} holds a restriction the reader does not know: {element!r}")
    elif name == "virtual_transport":
        match = re.fullmatch(r"([a-z]+):inet:(" + HOST + r"):(\d+)", value)
        if not match:
            found.error(where, f"{name} is not a delivery program and a host: {value!r}")
        else:
            found.use("postfix", "daemon-program", match.group(1), where)
    elif name in POSTFIX_FILTERS or name == "smtpd_sasl_path":
        match = re.fullmatch(r"inet:(" + HOST + r"):(\d+)", value)
        if not match or int(match.group(match.lastindex)) <= 1023:
            found.error(where, f"{name} is not a host and a port above 1023: {value!r}")
    elif name in ("milter_connect_timeout", "milter_command_timeout", "milter_content_timeout"):
        # Longer, and a filter that does not answer keeps a session past the time Mail waits for the transport.
        if not re.fullmatch(r"[0-9]{1,2}s", value) or not 1 <= int(value[:-1]) <= 30:
            found.error(where, f"{name} is not a time of 1 to 30 seconds: {value!r}")
    elif name == "smtpd_sasl_type":
        found.use("postfix", "sasl-server-type", value, where)
    elif not re.fullmatch(r"[A-Za-z0-9 ,./:=>?_-]*", value):
        found.error(where, f"{name} has a value the reader does not know: {value!r}")


def postfix(root, found):
    tables = {}
    names = sorted(path.name for path in root.iterdir())
    if any(not (root / name).is_file() for name in names):
        found.error("postfix", "holds something that is not a file")
        return
    for required in ("main.cf", "master.cf"):
        if required not in names:
            found.error("postfix", f"has no {required}")
            return
    parameters = set()
    for number, line in enumerate(lines_of(root / "main.cf", found, "postfix/main.cf"), 1):
        where = f"postfix/main.cf:{number}"
        match = re.fullmatch(r"([a-z0-9_]+) =(?: (\S.*))?", line)
        if not match or line != line.rstrip():
            found.error(where, f"is not one parameter and its value: {line!r}")
            continue
        if match.group(1) in parameters:
            found.error(where, f"sets {match.group(1)} a second time")
        parameters.add(match.group(1))
        found.use("postfix", "parameter", match.group(1), where)
        postfix_value(found, match.group(1), match.group(2) or "", where, tables)
    service, services, overrides, notices = None, set(), set(), {}
    for number, line in enumerate(lines_of(root / "master.cf", found, "postfix/master.cf"), 1):
        where = f"postfix/master.cf:{number}"
        if service is not None and line in CLOSED["postfix notice services"].get(service[0], ()):
            found.use("postfix", "parameter", line.split(" ")[4], where)
            if " body_checks " in line:
                found.use("postfix", "lookup-table-type", "regexp", where)
                found.use("postfix", "parameter", "config_directory", where)
                if "return_checks" in tables:
                    found.error(where, "body_checks reads the table return_checks as two kinds of table")
                tables["return_checks"] = "returns"
            notices.setdefault(service[0], []).append(line)
            continue
        override = re.fullmatch(r"  -o \{ ([a-z0-9_]+) = (\S.*) \}", line)
        if override:
            if service is None or service[1] != "inet":
                found.error(where, "an override that belongs to no network service")
            elif (service, override.group(1)) in overrides:
                found.error(where, f"sets {override.group(1)} a second time for one service")
            overrides.add((service, override.group(1)))
            found.use("postfix", "parameter", override.group(1), where)
            postfix_value(found, override.group(1), override.group(2), where, tables)
            continue
        fields = line.split(" ")
        if len(fields) != 8 or not all(fields):
            found.error(where, f"is not a service of eight fields: {line!r}")
            continue
        name, kind, private, unprivileged, chroot, wakeup, limit, program = fields
        service = (name, kind)
        if name in services:
            found.error(where, f"service {name} is there a second time")
        services.add(name)
        found.use("postfix", "master-service-type", kind, where)
        found.use("postfix", "daemon-program", program, where)
        if chroot != "n":
            found.error(where, f"service {name} runs in a chroot or leaves it to the default")
        if not (private in ("n", "-") and unprivileged == "-" and re.fullmatch(r"-|\d+\??", wakeup) and re.fullmatch(r"-|\d+", limit)):
            found.error(where, f"service {name} has a field the reader does not know")
        if kind == "inet":
            # A network service is named by the port the template chose. A name could carry an address to listen on.
            if not re.fullmatch(r"\d+", name) or int(name) <= 1023:
                found.error(where, f"network service {name!r} is not a port above 1023")
        elif line != CLOSED["postfix returns service"]:
            # One that Postfix ships. The one other is the template's own.
            found.use("postfix", "master-service", f"{name}/{kind}", where)
    for name, own in CLOSED["postfix notice services"].items():
        if notices.get(name) != own:
            found.error("postfix/master.cf", f"does not take the identifiers out of the transport's own notices at the service {name}")
    for parameter, value in (("virtual_transport", "lmtp"),):
        if value not in services:
            found.error("postfix/master.cf", f"has no service {value}, which {parameter} delivers through")
    if "local_transport" in parameters and "error" not in services:
        found.error("postfix/master.cf", "has no service error, which local_transport refuses through")
    # A message is bound to its mailbox (piece 8c-21): every part of the renaming is there, or nothing may be staged.
    for required in ("virtual_alias_domains", "virtual_alias_maps", "virtual_mailbox_domains", "virtual_mailbox_maps", "smtpd_recipient_restrictions",
                     "sender_canonical_classes", "sender_canonical_maps", "smtp_generic_maps", "lmtp_generic_maps", "sender_dependent_default_transport_maps", "lmtp_reply_filter"):
        if required not in parameters:
            found.error("postfix/main.cf", f"does not set {required}")
    hosted, renamed, delivered = set(), {}, set()
    # What each address is renamed to as a sender, where a return to that goes, what it is written as when a message leaves,
    # the senders that have a way out, and the end of every other.
    sent_as, returned, written_as, routed, ended = {}, {}, {}, set(), False
    # The postmaster that is nobody: the address that is renamed so, whether that form is discarded, and what is refused for good.
    unowned, discarded, refused = None, False, set()
    # The senders and the mailboxes of closed domains, whose mail stays in the queue, and the keys deferred at RCPT.
    kept, waiting, deferred = set(), set(), set()
    for name in names:
        if tables.get(name) == "domains":
            hosted |= {line.partition(" ")[0] for line in (root / name).read_text(errors="replace").split("\n") if line}
    for name in names:
        if name in ("main.cf", "master.cf"):
            continue
        where = f"postfix/{name}"
        if name not in tables:
            found.error(where, "is a file no parameter names as a table")
            continue
        if tables[name] in ("returns", "replies"):
            if lines_of(root / name, found, where) != CLOSED["postfix returns table" if tables[name] == "returns" else "postfix store replies"]:
                found.error(where, "is not the table that takes the identifiers out of the transport's own notices")
            continue
        if tables[name] == "headers":
            # Patterns, not keys: held to the closed text the template writes, so that no setting can reach them.
            lines = lines_of(root / name, found, where)
            if lines != CLOSED["postfix header check"]:
                found.error(where, "is not the header table the template writes")
            continue
        if tables[name] == "closed":
            lines = lines_of(root / name, found, where)
            if lines != CLOSED["postfix closed address"]:
                found.error(where, "is not the table that closes the internal form of an address")
            continue
        for number, line in enumerate(lines_of(root / name, found, where), 1):
            key, _, value = line.partition(" ")
            if tables[name] == "own" and value == MOVING:
                if not re.fullmatch(INTERNAL, key) or key in waiting or "retry" not in services:
                    found.error(f"{where}:{number}", "is not one mailbox whose mail waits in the queue")
                waiting.add(key)
                found.use("postfix", "daemon-program", "error", f"{where}:{number}")
                continue
            if tables[name] == "own":
                # A name of the server is refused and the postmaster of one is discarded: two fixed texts and no other end.
                program = CLOSED["postfix own address"].get(value)
                discarded = discarded or key == NOBODY
                named = key
                if program == "discard" and key != NOBODY and key.startswith("postmaster@") and not internal(key):
                    named = key.partition("@")[2]
                if not (re.fullmatch(HOST, key) if program == "error" else program == "discard" and (key == NOBODY or named != key and re.fullmatch(HOST, named))):
                    found.error(f"{where}:{number}", "is not a line of the table of the server's own names")
                    continue
                found.use("postfix", "daemon-program", program, f"{where}:{number}")
                if program not in services:
                    found.error(f"{where}:{number}", f"delivers through the service {program}, which master.cf does not have")
                if named in hosted:
                    found.error(f"{where}:{number}", f"names {key}, which is hosted: its mail would not reach the store")
                continue
            kind = tables[name]
            if kind == "access":
                if f"mailbox.invalid {value}" in CLOSED["postfix closed address"]:
                    refused.add(key)
                if value.startswith("450 4.2.1 "):
                    deferred.add(key)
                good = re.fullmatch(KEY, key) and re.fullmatch(r"[45]\d\d [245]\.\d\.\d [A-Za-z ]+", value) and not internal(key)
            elif kind == "domains":
                good = re.fullmatch(DOMAIN, key) and value == "hosted" and not internal(key)
            elif kind == "aliases" and value == NOBODY:
                # The postmaster of the server's name, when it is hosted and has no such mailbox: one line at most.
                good = key.startswith("postmaster@") and key.partition("@")[2] in hosted and unowned is None
                if good:
                    unowned = key
            elif kind == "aliases" and re.fullmatch(SENDER, key):
                # A return to a sender: from the one name of a mailbox to the other.
                good = re.fullmatch(INTERNAL, value) and key not in returned
                if good:
                    returned[key] = value
            elif kind == "identities":
                good = re.fullmatch(ADDRESS, key) and not internal(key) and re.fullmatch(SENDER, value) and key not in sent_as
                if good:
                    sent_as[key] = value
            elif kind == "aliases":
                # An address of a hosted domain, renamed to one mailbox's internal address. No other renaming exists:
                # none to an address outside, none to a second address, none of a whole domain.
                good = (re.fullmatch(ADDRESS, key) and key.partition("@")[2] in hosted and re.fullmatch(INTERNAL, value)
                        and value not in renamed.values())
                if good:
                    renamed[key] = value
            elif kind == "senders":
                good = re.fullmatch(SENDER, key) and re.fullmatch(ADDRESS, value) and not internal(value) and key not in written_as
                if good:
                    written_as[key] = value
            elif kind == "routes" and key == "@" + SENDER_DOMAIN:
                found.use("postfix", "daemon-program", "error", f"{where}:{number}")
                good = value == NO_SENDER and not ended
                ended = True
            elif kind == "routes":
                # DUNNO, or for the mailbox of a closed domain: what its member submitted stays in the queue.
                if value == MOVING:
                    found.use("postfix", "daemon-program", "error", f"{where}:{number}")
                    kept.add(key.replace(SENDER_DOMAIN, INTERNAL_DOMAIN))
                good = re.fullmatch(SENDER, key) and (value == "DUNNO" or value == MOVING and "retry" in services) and key not in routed
                if good:
                    routed.add(key)
            elif kind == "mailboxes":
                good = re.fullmatch(INTERNAL, key) and value == "hosted" and key not in delivered
                if good:
                    delivered.add(key)
            else:
                good = re.fullmatch(KEY, key) and re.fullmatch(KEY, value) and not internal(key) and not internal(value)
            if not good:
                found.error(f"{where}:{number}", "is not a key and a value of this table")
    if set(renamed.values()) != delivered:
        found.error("postfix", "does not deliver exactly the mailboxes that its addresses are renamed to")
    # A sender is the mailbox while the transport holds the message and the address outside: the same renaming with the
    # other domain, back again as the message leaves, a return to the mailbox itself, and no way out for the sender of a
    # mailbox that is gone. The table that is asked for recipients and headers too holds no name a recipient can have.
    def sender(name):
        return name.replace(INTERNAL_DOMAIN, SENDER_DOMAIN)
    if sent_as != {key: sender(value) for key, value in renamed.items()}:
        found.error("postfix", "does not hold each sender as the mailbox that its address is renamed to")
    if returned != {sender(name): name for name in delivered}:
        found.error("postfix", "does not return a message to the mailbox that sent it")
    if written_as != {sender(value): key for key, value in renamed.items()}:
        found.error("postfix", "does not write each mailbox's identifier as the address that is renamed to it")
    if not ended or routed != {sender(name) for name in delivered}:
        found.error("postfix", "does not keep the mail of exactly the mailboxes that are gone from other servers")
    # A closed domain is closed in every way or in none: its mailboxes are the ones whose mail waits, all of them, what
    # their members submitted waits too, and the domain is deferred at RCPT.
    closed = {address.partition("@")[2] for address, to in renamed.items() if to in waiting}
    if waiting != {to for address, to in renamed.items() if address.partition("@")[2] in closed} or kept != waiting or not closed <= deferred:
        found.error("postfix", "does not keep in the queue exactly the mail of the domains that are closed")
    # Renamed to nobody and not discarded, its mail would be returned to a sender anyone can claim to be; discarded
    # and not refused at RCPT, mail that a sender addressed to it would be lost without a word.
    if (unowned is not None) != discarded or unowned is not None and (unowned not in refused or unowned in renamed):
        found.error("postfix", "does not refuse and discard exactly the one postmaster that is no mailbox")
    for name in tables:
        if name is not None and name not in names:
            found.error("postfix", f"names the table {name}, which is not rendered")
    return renamed, {address.partition("@")[0] for address in waiting}


# ---------------------------------------------------------------- Dovecot

def sieve(path, found, where, allowed_requires):
    """A generated script: its extensions, and every word outside a string against the closed set."""
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        found.error(where, "is not UTF-8 text")
        return
    tokens, position = [], 0
    pattern = re.compile(r'\s+|"((?:[^"\\\x00-\x1f]|\\["\\])*)"|(:?[a-z][a-z0-9_]*)|([\[\](){},;])')
    while position < len(text):
        match = pattern.match(text, position)
        if not match:
            found.error(where, f"holds text that is no part of a generated script, at character {position}")
            return
        position = match.end()
        if match.group(1) is not None:
            tokens.append(("string", match.group(1)))
        elif match.group(2):
            tokens.append(("word", match.group(2)))
        elif match.group(3):
            tokens.append(("sign", match.group(3)))
    required, index = set(), 0
    while index < len(tokens):
        kind, value = tokens[index]
        if kind == "word" and value == "require":
            index += 1
            if index >= len(tokens) or tokens[index] != ("sign", "["):
                found.error(where, "has a require that is not a list")
                return
            index += 1
            while index < len(tokens) and tokens[index] != ("sign", "]"):
                if tokens[index][0] == "string":
                    required.add(tokens[index][1])
                    found.use("dovecot", "sieve-extension", tokens[index][1], where)
                elif tokens[index] != ("sign", ","):
                    found.error(where, "has a require that is not a list of names")
                    return
                index += 1
        elif kind == "word":
            if value not in CLOSED["sieve word"]:
                found.error(where, f"uses {value!r}, which no generated script uses")
            elif CLOSED["sieve word"][value] and CLOSED["sieve word"][value] not in required:
                found.error(where, f"uses {value!r} without requiring {CLOSED['sieve word'][value]}")
        index += 1
    if not required <= allowed_requires:
        found.error(where, f"requires {sorted(required - allowed_requires)}, which sieve_extensions does not load")


def dovecot(root, found):
    conf = root / "dovecot.conf"
    if not conf.is_file():
        found.error("dovecot", "has no dovecot.conf")
        return
    known = found.known
    stack, settings, referenced, placed, opened = [], {}, set(), set(), set()
    for number, line in enumerate(lines_of(conf, found, "dovecot/dovecot.conf"), 1):
        where = f"dovecot/dovecot.conf:{number}"
        text = line.strip()
        if line != line.rstrip() or not text or line[:len(line) - len(line.lstrip())] != "  " * (len(stack) - (text == "}")):
            found.error(where, f"is not indented as the template writes it: {line!r}")
            continue
        if text == "}":
            if not stack:
                found.error(where, "closes a section that is not open")
            else:
                stack.pop()
            continue
        section = re.fullmatch(r"([a-z_]+)(?: ([A-Za-z0-9-]+))? \{", text)
        if section:
            word, label = section.groups()
            if label is None and ("dovecot", "setting", word) in known and not (stack and stack[-1][0] == "list"):
                # A setting that is a list of names, written as a block: each line below is one name.
                found.use("dovecot", "setting", word, where)
                stack.append(("list", word))
                if tuple(stack) in opened:
                    found.error(where, f"section {word} is there a second time")
                opened.add(tuple(stack))
                continue
            found.use("dovecot", "config-filter", word, where)
            if label is None:
                found.error(where, f"section {word} has no name")
            elif ("dovecot", "setting", f"{word}_name") in known:
                found.use("dovecot", "setting", f"{word}_name", where)
            if label is not None and word in DOVECOT_LABELS:
                found.use("dovecot", DOVECOT_LABELS[word], label, where)
            stack.append((word, label))
            if tuple(stack) in opened:
                found.error(where, f"section {word} {label} is there a second time")
            opened.add(tuple(stack))
            continue
        setting = re.fullmatch(r"([a-z0-9_]+) =(?: (\S.*))?", text)
        if not setting:
            found.error(where, f"is not a setting, a section or its end: {line!r}")
            continue
        key, value = setting.group(1), setting.group(2) or ""
        if stack and stack[-1][0] == "list":
            if value != "yes" or (tuple(stack), key) in placed:
                found.error(where, f"{stack[-1][1]} holds something else than a name that is on, once")
            placed.add((tuple(stack), key))
            found.use("dovecot", DOVECOT_VALUES.get(stack[-1][1], "setting"), key, where)
            continue
        filters = [word for word, _ in stack if word != "list"]
        candidates = [("setting", f"{filters[-1]}_{key}")] if filters else []
        candidates.append(("setting", key))
        resolved = found.first("dovecot", candidates, where)
        if not resolved:
            continue
        name = resolved[1]
        place = (tuple(stack), name)
        if place in placed:
            found.error(where, f"sets {name} a second time in one section")
        placed.add(place)
        settings.setdefault(name, []).append(value)
        for variable in re.findall(r"%\{[^}]*\}|%[A-Za-z]|\$[A-Za-z_{]+", value):
            if variable not in CLOSED["dovecot variable"]:
                found.error(where, f"{name} uses the variable {variable}")
        if secret_value(found, "dovecot", name, value, where):
            pass
        elif name == "service_executable":
            service = stack[-1] if stack and stack[-1][0] == "service" else (None, None)
            if value != DOVECOT_EXECUTABLE + str(service[1]) or ("dovecot", "program", service[1]) not in known:
                found.error(where, f"a service started by {value!r}, which is not the image's loader and that service's own program")
        elif name in DOVECOT_VALUES:
            for word in value.split():
                found.use("dovecot", DOVECOT_VALUES[name], word.upper() if name == "auth_mechanisms" else word, where)
        elif name == "service_chroot":
            if value:
                found.error(where, "a service in a chroot, which needs a capability the workload does not have")
        elif name == "inet_listener_port":
            if not re.fullmatch(r"\d+", value) or 0 < int(value) <= 1023:
                found.error(where, f"a listener on port {value}, which is not above 1023")
        elif name == "lmtp_hdr_delivery_address":
            # Neither the internal address nor a recipient a sender could name is written into a stored message.
            if value != "none":
                found.error(where, f"{name} writes a delivery address into the message: {value!r}")
        elif name in ("passwd_file_path", "sieve_script_path"):
            match = re.fullmatch(r"/revision/current/dovecot/([a-z/]+?)(/%\{user\}\.sieve|/%\{user \| domain\}\.sieve|\.sieve)?", value)
            if not match or (name == "passwd_file_path") != (match.group(2) is None):
                found.error(where, f"{name} is outside the revision: {value!r}")
            else:
                kind = {None: "file", ".sieve": "script", "/%{user}.sieve": "mailbox", "/%{user | domain}.sieve": "domain"}[match.group(2)]
                referenced.add((match.group(1), kind))
        elif not re.fullmatch(r"[A-Za-z0-9 ./:@~\\_-]*|%\{user \| lower\}", value):
            found.error(where, f"{name} has a value the reader does not know: {value!r}")
    if stack:
        found.error("dovecot/dovecot.conf", "ends inside a section")
    if settings.get("lmtp_hdr_delivery_address") != ["none"]:
        found.error("dovecot/dovecot.conf", "does not keep the delivery address out of a stored message (lmtp_hdr_delivery_address)")
    extensions = set(" ".join(settings.get("sieve_extensions", [])).split())
    homes, delivered = {}, {}
    files = sorted(str(path.relative_to(root)) for path in root.rglob("*") if path.is_file())
    for name in files:
        where = f"dovecot/{name}"
        if name == "dovecot.conf":
            continue
        if name == "closed":
            # The mailboxes of closed domains, for the agent: the store reads no such file, so no setting names it.
            continue
        if name in ("passwd", "users"):
            if (name, "file") not in referenced:
                found.error(where, "is a user file no setting names")
            for number, line in enumerate(lines_of(root / name, found, where), 1):
                fields = line.split(":")
                if name == "passwd":
                    match = len(fields) == 2 and re.fullmatch(ADDRESS, fields[0]) and not internal(fields[0]) and re.fullmatch(r"\{([A-Z0-9-]+)\}(\$[A-Za-z0-9+/=,$]+)", fields[1])
                    if not match:
                        found.error(f"{where}:{number}", "is not an address and one salted hash")
                    else:
                        found.use("dovecot", "password-scheme", match.group(1), f"{where}:{number}")
                elif not (len(fields) in (6, 8) and fields[1] == "" and fields[2].isdigit() and fields[3].isdigit()
                          and fields[4] == "" and re.fullmatch(r"/srv/vmail/[a-z0-9-]+/[0-9a-f-]{36}", fields[5])):
                    found.error(f"{where}:{number}", "is not an address, a user, a group and a directory below the mail volume")
                elif len(fields) == 6 and re.fullmatch(ADDRESS, fields[0]) and not internal(fields[0]) and fields[0] not in homes:
                    homes[fields[0]] = fields[5]
                elif (len(fields) == 8 and re.fullmatch(INTERNAL, fields[0]) and fields[5].endswith("/" + fields[0].partition("@")[0]) and fields[6] == ""
                      and fields[7].startswith("userdb_user=") and re.fullmatch(ADDRESS, fields[7][len("userdb_user="):]) and fields[0] not in delivered):
                    # The line a delivery is found by: the mailbox's identifier, its own directory, and the address
                    # the delivery then runs under.
                    delivered[fields[0]] = (fields[7][len("userdb_user="):], fields[5])
                else:
                    found.error(f"{where}:{number}", "is not an address, a user, a group and a directory below the mail volume")
            if name == "users" and (sorted(address for address, _ in delivered.values()) != sorted(homes)
                                    or any(homes.get(address) != home for address, home in delivered.values())):
                found.error(where, "does not name every mailbox once by its address and once by its internal address, with one directory")
            continue
        directory, _, script = name.rpartition("/")
        stem = script[:-len(".sieve")]
        if not script.endswith(".sieve") or not ((name[:-len(".sieve")], "script") in referenced or (directory, "mailbox") in referenced
                                                 or (directory, "domain") in referenced):
            found.error(where, "is a file no setting names")
            continue
        if (directory, "mailbox") in referenced and not re.fullmatch(ADDRESS, stem):
            found.error(where, "is a script of no mailbox")
        if (directory, "domain") in referenced and not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", stem):
            found.error(where, "is a script of no domain")
        sieve(root / name, found, where, extensions)
    closed = set()
    if "closed" in files:
        signs_in = {line.split(":")[0] for line in lines_of(root / "passwd", found, "dovecot/passwd")} if "passwd" in files else set()
        for number, line in enumerate(lines_of(root / "closed", found, "dovecot/closed"), 1):
            address, _ = delivered.get(f"{line}@{INTERNAL_DOMAIN}", (None, None))
            if address is None or line in closed:
                found.error(f"dovecot/closed:{number}", "is not the identifier of a mailbox of the store, once")
            elif address in signs_in:
                # Nobody signs in to a mailbox that is being copied.
                found.error(f"dovecot/closed:{number}", "names a mailbox that has a sign-in")
            closed.add(line)
        if not closed:
            found.error("dovecot/closed", "names no mailbox")
    return {address: key for key, (address, _) in delivered.items()}, closed


# ---------------------------------------------------------------- Rspamd

# The one content rule a revision may hold, as the template writes it (src/engine/a/render/rspamd.rs, TEST_RULE). Its
# name is Mail's own, so the inventory of the program can not list it.
TEST_RULE = ["regexp {", '  "FP_TEST_PATTERN" {',
             '    re = "/XJS[*]C4JDBQADN1[.]NSBN3[*]2IDNEN[*]GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL[*]C[.]34X/{mime}";',
             "    score = 10;", "  }", "}"]


def from_rule(key, address):
    """The rule that keeps a member to the mailbox's own address in the From field, as the template writes it
    (src/engine/a/render/rspamd.rs, from_rule)."""
    exact = address.replace(".", "[.]").replace("+", "[+]")
    return [f'  "fp-from-{key}" {{', f'    user = "/^{exact}$/i";', "    header {",
            r'''      "From" = "/^(?!\\s*(?:(?:\"(?:[^\"\\\\]|\\\\.)*\"|[^<>@]*)\\s*<ADDRESS>|ADDRESS)\\s*$)/is";'''.replace("ADDRESS", exact),
            "    }", "    apply {", "      actions {", "        reject = 0;", "      }", "      messages {",
            '        smtp_message = "The From address is not the address of the signed-in mailbox";', "      }", "    }", "  }"]


def from_rules(renamed):
    """The whole section: one rule for each mailbox the transport knows, in the order of their addresses."""
    if not renamed:
        return []
    return ["settings {"] + [line for address in sorted(renamed) for line in from_rule(renamed[address].split("@")[0], address)] + ["}"]


def rspamd_tree(lines, found, renamed):
    """The settings of the one file as (path, value, line number). A path is the names of the sections around a key."""
    stack, leaves, placed, opened = [], [], set(), set()
    # The rule is taken as a whole, once. A second one, another one or a changed one is read like any other section,
    # and nothing on the list allows it.
    rule = test_rule(lines)
    if rule is not None:
        found.use("rspamd", "module", "regexp", f"rspamd/rspamd.conf:{rule + 1}")
        opened.add((("regexp", None, False),))
    # The rules on the From field are taken the same way: exactly those of the mailboxes, all of them.
    own = from_rules(renamed)
    ruled = next((at for at in range(len(lines)) if lines[at:at + len(own)] == own), None) if own else None
    if ruled is not None:
        found.use("rspamd", "module", "settings", f"rspamd/rspamd.conf:{ruled + 1}")
        opened.add((("settings", None, False),))
    elif own:
        found.error("rspamd/rspamd.conf", "does not hold the rule on the From field for exactly the mailboxes the transport knows")
    for number, line in enumerate(lines, 1):
        where = f"rspamd/rspamd.conf:{number}"
        if ruled is not None and ruled < number <= ruled + len(own):
            if stack:
                found.error(where, "the rules on the From field inside another section")
            continue
        if rule is not None and rule < number <= rule + len(TEST_RULE):
            if stack:
                found.error(where, "the test pattern's rule inside another section")
            continue
        text = line.strip()
        if line != line.rstrip() or not text or line[:len(line) - len(line.lstrip())] != "  " * (len(stack) - (text == "}")):
            found.error(where, f"is not indented as the template writes it: {line!r}")
            continue
        if text == "}":
            if not stack:
                found.error(where, "closes a section that is not open")
            else:
                stack.pop()
            continue
        section = re.fullmatch(r'(?:([a-z_]+)|"([A-Za-z0-9_.-]+)")(?: "([a-z_]+)")? \{', text)
        if section:
            stack.append((section.group(1) or section.group(2), section.group(3), section.group(2) is not None))
            if tuple(stack) in opened:
                found.error(where, "a section that is there a second time")
            opened.add(tuple(stack))
            continue
        setting = re.fullmatch(r'([a-z_]+) = (true|false|\d+|"[^"\\\x00-\x1f]*"|\["[^"\\\x00-\x1f]*"(?:, "[^"\\\x00-\x1f]*")*\]);', text)
        if not setting:
            found.error(where, f"is not a setting, a section or its end: {line!r}")
            continue
        place = (tuple(stack), setting.group(1))
        if place in placed:
            found.error(where, f"sets {setting.group(1)} a second time in one section")
        placed.add(place)
        leaves.append((list(stack), setting.group(1), setting.group(2), where))
    if stack:
        found.error("rspamd/rspamd.conf", "ends inside a section")
    return leaves


def test_rule(lines):
    """The index of the line the test pattern's rule begins on, or None."""
    return next((at for at in range(len(lines)) if lines[at:at + len(TEST_RULE)] == TEST_RULE), None)


def rspamd(root, found, off, renamed):
    names = sorted(str(path.relative_to(root)) for path in root.rglob("*"))
    if names != ["rspamd.conf"]:
        found.error("rspamd", f"holds more than its one file: {names}")
        return
    lines = lines_of(root / "rspamd.conf", found, "rspamd/rspamd.conf")
    for sections, key, value, where in rspamd_tree(lines, found, renamed):
        for variable in re.findall(r"\$[A-Za-z_{][A-Za-z0-9_}/.]*", value):
            if variable not in CLOSED["rspamd variable"]:
                found.error(where, f"{key} uses the variable {variable}")
        top = sections[0][0] if sections else key
        path = []
        for name, label, quoted in sections:
            path.append(name)
            if label is not None:
                path.append(label)
        path.append(key)
        if top == "worker":
            kind = sections[0][1]
            if kind is None:
                found.error(where, "a worker without a type")
                continue
            found.use("rspamd", "worker-type", kind, where)
            rest = [name for section in sections[1:] for name in section[:2] if name is not None] + [key]
            found.first("rspamd", [("option", ".".join(["workers", kind] + rest)), ("packaged-config-key", ".".join(["worker", kind] + rest))], where)
            if key == "bind_socket":
                match = re.fullmatch(r'"(\*|127\.0\.0\.1):(\d+)"', value)
                if not match or int(match.group(2)) <= 1023:
                    found.error(where, f"a listener that is not on a port above 1023: {value}")
            continue
        if top == "group":
            # One weight of the score table: group "NAME" { symbols { "SYMBOL" { weight = N; } } }, and nothing else.
            group = sections[0][1]
            shaped = (len(sections) == 3 and group is not None and sections[1] == ("symbols", None, False) and sections[2][1] is None
                      and sections[2][2] and re.fullmatch(r"[A-Z][A-Z0-9_]*", sections[2][0]) and key == "weight" and re.fullmatch(r"\d{1,2}", value))
            if not shaped:
                found.error(where, "a group that holds something else than the weight of a symbol, a whole number below 100")
                continue
            found.use("rspamd", "symbol-group", group, where)
            found.use("rspamd", "symbol", sections[2][0], where)
            found.use("rspamd", "packaged-config-key", f"group.{group}.symbols.{sections[2][0]}.weight", where)
            continue
        if any(label is not None for _, label, _ in sections):
            found.error(where, "a named section outside a worker")
            continue
        if ("rspamd", "module", top) in found.known and top not in ("options", "actions", "modules", "lua", "logging"):
            found.use("rspamd", "module", top, where)
            if top in off:
                found.error(where, f"configures the module {top}, which the allow-list says is off")
            quoted = [index for index, section in enumerate(sections) if section[2]]
            if quoted:
                # A table keyed by a domain: the key is a value, and each entry holds options of the module itself.
                if len(quoted) != 1 or quoted[0] != 2 or len(sections) != 3 or not re.fullmatch(DOMAIN, sections[2][0]):
                    found.error(where, "a quoted section that is not one domain in a table of the module")
                    continue
                found.use("rspamd", "module-option", ".".join(path[:2]), where)
                found.use("rspamd", "module-option", f"{top}.{key}", where)
                secret_value(found, "rspamd", f"{top}.{key}", value, where)
            else:
                found.use("rspamd", "module-option", ".".join(path), where)
                secret_value(found, "rspamd", ".".join(path), value, where)
            continue
        if any(section[2] for section in sections):
            found.error(where, "a quoted section outside a module")
            continue
        if path == ["options", "gtube_patterns"] and value != '"disable"':
            found.error(where, f"{key} is not what the template writes: {value}")
        secret_value(found, "rspamd", ".".join(path), value, where)
        resolved = found.first("rspamd", [("option", ".".join(path)), ("packaged-config-key", ".".join(path))], where)
        if resolved == ("option", "options.filters"):
            for module in value.strip('"').split(","):
                found.use("rspamd", "module", module, where)
                if module in off:
                    found.error(where, f"turns on the module {module}, which the allow-list says is off")
            # The module without the rule would run whatever else gives it rules.
            if ("regexp" in value.strip('"').split(",")) != (test_rule(lines) is not None):
                found.error(where, "the module regexp and the test pattern's rule are there only together")


def read(rendered, inventory, off=()):
    """Every identifier the tree at rendered sets or names, and every error of reading it."""
    found = Found(inventory)
    root = pathlib.Path(rendered)
    present = sorted(path.name for path in root.iterdir()) if root.is_dir() else []
    extra = [name for name in present if name not in ("postfix", "dovecot", "rspamd", "revision.sha256")]
    if extra or not all((root / program).is_dir() for program in ("postfix", "dovecot", "rspamd")):
        found.error(str(rendered), f"is not a revision of the three programs (found {present})")
        return found
    if (root / "revision.sha256").exists() and not re.fullmatch(r"[0-9a-f]{64}\n", (root / "revision.sha256").read_text()):
        found.error("revision.sha256", "is not one SHA-256")
    renamed = postfix(root / "postfix", found)
    delivered = dovecot(root / "dovecot", found)
    # The transport and the store agree on every mailbox: what an address is renamed to is what the store finds it by.
    if renamed is not None and delivered is not None and renamed[0] != delivered[0]:
        found.error("postfix/virtual_aliases", "does not rename each address to the internal address the store knows its mailbox by")
    if renamed is not None and delivered is not None and renamed[1] != delivered[1]:
        found.error("dovecot/closed", "does not name the mailboxes whose mail the transport keeps in the queue")
    rspamd(root / "rspamd", found, set(off), renamed[0] if renamed is not None else {})
    return found
