"""Helpers of the Engine A harness that need more than a shell: reading a revision directory, staging it into a
workload's revision volume, writing the test resolver's zone, and comparing what runs with the image lock.

  plan REVISION            prints, as NAME=value lines, what the harness takes from the revision it was given: the
                           host name, the hosted domains, the listener ports, the maximum message size and the DKIM
                           keys the filter names. Refuses a revision that holds a key or reads one from anywhere but
                           the operator secrets the definitions mount.
  keys REVISION OUT [NAME] makes the run's test keys in OUT: a TLS key and certificate for the engine and for the
                           peer, one DKIM key for each key the revision names, and one for the peer. Test material;
                           it leaves with the run. NAME begins the workloads' container names: the engine's certificate
                           carries them too, and a second binding names the workloads by them.
  volume PROGRAM           copies /input/PROGRAM into /volume/revisions/HASH/PROGRAM and points /volume/current at
                           it, owned as the profile says and with the modes the renderer's writer gave the files; and
                           fills the program's operator secret, mounted at /secret, with its test keys from /keys.
                           No key goes into the revision volume.
  space PROGRAM            fails unless every volume of the program that declares min_free_mib in the profile,
                           mounted at its own path, has that much free space, and at least one and a half times
                           PLAN_MESSAGE_BYTES (the second argument)
  zone PLAN SECRETS OUT TRANSPORT_ADDRESS PEER_ADDRESS [MAIL_ADDRESS]
                           writes the zone file of the test resolver: the hosted domains, the peer with its SPF, DKIM
                           and DMARC records, and a synthetic domain that publishes a reject policy and sends from nowhere
  links ROOT REVISION      fails unless the transport's configuration connects to the other workloads by exactly the
                           names and ports of the links in the hardening profile (deploy/engine-a/hardening.json,
                           network), so that the renderer's inputs and the deployment definitions agree
  secret-manifests SECRETS NAMESPACE
                           prints the Kubernetes Secrets the chart expects, with the run's test keys
  verdict SUBJECT          reads the filter's log on standard input and prints what it decided for the one message with
                           that subject (its Message-ID holds the subject): the action, the score and the symbols
  running ROOT RECORD      reads "program reference image-id" lines and fails unless each is what the lock and the
                           run's image record give
  isolation NETWORK QUERIES ZONE
                           reads "docker inspect" of the run's containers and fails on a published port, a second
                           network, a network that is not internal, or a query for a name outside the synthetic zones
  profile ROOT STATUS_DIRECTORY
                           reads "docker inspect" of the three workloads and STATUS_DIRECTORY/PROGRAM.status (the
                           program's /proc/1/status) and .processes ("docker top"), and fails unless what the
                           runtime reports is the recorded hardening profile, neither looser nor different
  profile-k3s ROOT STATUS_DIRECTORY
                           the same for the Helm leg: reads "kubectl get pods -o json" of the engine's namespace and
                           STATUS_DIRECTORY/PROGRAM.status, .mountinfo (the pod's /proc/1) and .processes ("UID COMMAND"
                           of every process of the pod's container, read by the node), and fails unless the pods as
                           admitted and as they run are the recorded profile, with the listed exceptions and no other
  leaks LOGS ACCOUNTS SECRETS
                           reads every file of the directory LOGS (the logs of a run's workloads and of Mail's cases)
                           and fails when one holds a credential of ACCOUNTS or of a live case, as it is or in the
                           base64 of a sign-in, a credential's hash, or a line of a private key of SECRETS. It fails
                           too when a log is empty or no log names an account: a search of nothing shows nothing.

Standard library only. Synthetic .test names only.
"""
import hashlib, json, os, pathlib, re, shutil, subprocess, sys

PROGRAMS = ("postfix", "dovecot", "rspamd")
DOMAIN = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.test\Z")
KEY_NAME = re.compile(r"[a-z0-9][a-z0-9-]*\Z")
# The only places a key may be read from: the operator secrets that the definitions mount read-only for each
# workload (deploy/engine-a/hardening.json). A revision never holds a key (PRD 0093, Security).
SECRETS = {"postfix": ("postfix-tls", "/secrets/tls"), "dovecot": ("dovecot-tls", "/secrets/tls"), "rspamd": ("rspamd-dkim", "/secrets/dkim")}
AGENT_SECRET, AGENT_FILES = "/secrets/agent", ("ca.pem", "cert.pem", "key.pem")
TLS_KEY, TLS_CERTIFICATE, DKIM_KEYS = "/secrets/tls/key.pem", "/secrets/tls/cert.pem", "/secrets/dkim"
# How the renderer's writer stages a file (src/engine/a/render, staging): Postfix reads as root and refuses a file
# others could write; the other two programs own their files. Measured in piece 8d: 0640 and not 0440, because
# Pigeonhole gives the directories it makes the mode of the script it runs.
FILE_MODES = {"postfix": 0o644, "dovecot": 0o640, "rspamd": 0o640}
PEER, FORGED = "peer.test", "forged.test"
DOUBTFUL = "doubtful.test"   # it says nothing about who sends for it, and its policy is to quarantine: 6 in Mail's score table
UNREACHABLE = "unreachable.test"   # a zone whose name servers do not answer: the test resolver fails every query for it
PEER_SELECTOR = "peer-test-2026"
PROBE = "leak-probe.invalid"
# The name of an address of the test network (192.0.2.0/24) or of a pod of the K3s leg's node (10.42.0.0/16, the
# range K3s gives a single node): the transport's pod asks its one resolver who connected. Refused, like every name
# outside the zones; counted apart so that any other name still fails the run.
REVERSE = re.compile(r"(\d+\.2\.0\.192|\d+\.\d+\.42\.10)\.in-addr\.arpa\Z")
# The same for the network of a second installation (198.51.100.0/24, moves.sh), and only for a run that is on it.
REVERSE_SECOND = re.compile(r"\d+\.100\.51\.198\.in-addr\.arpa\Z")


def fail(message):
    sys.exit("FAIL " + message)


def plan(revision):
    revision = pathlib.Path(revision)
    for program in PROGRAMS:
        if not (revision / program).is_dir():
            fail("the revision directory %s has no %s directory" % (revision, program))
    main = (revision / "postfix/main.cf").read_text()
    master = (revision / "postfix/master.cf").read_text()
    dovecot = (revision / "dovecot/dovecot.conf").read_text()
    rspamd = (revision / "rspamd/rspamd.conf").read_text()
    # A revision holds no key and reads none from itself: every key comes from the operator secret of its workload.
    for path in sorted(p for p in revision.rglob("*") if p.is_file()):
        data = path.read_bytes()
        if b"PRIVATE KEY" in data or b"BEGIN " in data or path.suffix in (".pem", ".key"):
            fail("the revision holds key material in %s. A key is an operator secret and never part of a revision." % path.relative_to(revision))
        if b"/revision/secrets" in data or re.search(rb"/revision/[^\s\",;]*\.(pem|key)\b", data):
            fail("%s reads a key from inside the revision volume. A key is an operator secret: the definitions mount it "
                 "read-only under /secrets, and nothing else may hold one." % path.relative_to(revision))
    allowed = {"postfix/main.cf": {TLS_KEY, TLS_CERTIFICATE}, "dovecot/dovecot.conf": {TLS_KEY, TLS_CERTIFICATE}, "rspamd/rspamd.conf": None}
    for name, text in (("postfix/main.cf", main), ("dovecot/dovecot.conf", dovecot), ("rspamd/rspamd.conf", rspamd)):
        for path in re.findall(r"(?<![\w/])/secrets[^\s\",;]*", text):
            if not (path in allowed[name] if allowed[name] is not None else re.fullmatch(DKIM_KEYS + r"/[a-z0-9][a-z0-9-]*\.key", path)):
                fail("%s names %s, which is not in the operator secret this workload mounts" % (name, path))
    if not re.search(r"^smtpd_tls_chain_files = %s, %s$" % (TLS_KEY, TLS_CERTIFICATE), main, re.M) \
            or not re.search(r"^ssl_server_key_file = %s$" % TLS_KEY, dovecot, re.M) or not re.search(r"^ssl_server_cert_file = %s$" % TLS_CERTIFICATE, dovecot, re.M):
        fail("the transport and the store must read the TLS key and certificate from %s and %s" % (TLS_KEY, TLS_CERTIFICATE))
    hostname = re.search(r"^myhostname = (\S+)$", main, re.M)
    domains = [line.split()[0] for line in (revision / "postfix/virtual_domains").read_text().splitlines() if line.strip()]
    if not hostname or not DOMAIN.match(hostname.group(1)) or not domains or not all(DOMAIN.match(d) for d in domains):
        fail("the host name and every hosted domain of the revision must be synthetic names under .test")
    services = []
    for line in master.splitlines():
        match = re.match(r"(\d+) inet \S+ \S+ \S+ \S+ \S+ smtpd\Z", line)
        if match:
            services.append([int(match.group(1)), False])
        elif line.startswith("  -o ") and services and re.search(r"smtpd_sasl_auth_enable\s*=\s*yes", line):
            services[-1][1] = True
    smtp = [port for port, sign_in in services if not sign_in]
    submission = [port for port, sign_in in services if sign_in]
    imaps = re.search(r"inet_listener imaps \{\s*port = (\d+)", dovecot)
    resolver = re.search(r"nameserver = \[\"([0-9.]+)\"\]", rspamd)
    size = re.search(r"^message_size_limit = (\d+)$", main, re.M)
    if len(smtp) != 1 or len(submission) != 1 or not imaps or not resolver or not size:
        fail("the revision must have one SMTP service without sign-in, one with, an IMAP listener in TLS, one resolver address and a maximum message size")
    if min(smtp[0], submission[0], int(imaps.group(1))) < 1024:
        fail("a listener below port 1024 cannot be opened: the profile gives no capability for it")
    keys = re.findall(r"\"([a-z0-9.-]+)\" \{\s*selector = \"([^\"]+)\";\s*path = \"([^\"]+)\";", rspamd)
    for domain, selector, path in keys:
        if not DOMAIN.match(domain) or not KEY_NAME.match(selector) or path != "%s/%s.key" % (DKIM_KEYS, selector):
            fail("the DKIM key of %s must be named by its selector and read from %s/SELECTOR.key" % (domain, DKIM_KEYS))
    if set(domains) & {PEER, FORGED, DOUBTFUL, UNREACHABLE} or any(d.endswith("." + z) for d in domains for z in (PEER, FORGED, DOUBTFUL, UNREACHABLE)):
        fail("the revision hosts a domain the harness keeps for the synthetic peer")
    print("PLAN_HOSTNAME=%s" % hostname.group(1))
    print("PLAN_DOMAINS=%s" % ",".join(domains))
    print("PLAN_SMTP_PORT=%d" % smtp[0])
    print("PLAN_SUBMISSION_PORT=%d" % submission[0])
    print("PLAN_IMAPS_PORT=%s" % imaps.group(1))
    print("PLAN_RESOLVER=%s" % resolver.group(1))
    print("PLAN_MESSAGE_BYTES=%s" % size.group(1))
    print("PLAN_DKIM=%s" % ",".join("%s:%s" % (domain, selector) for domain, selector, _ in keys))


def read_plan(path):
    return dict(line.split("=", 1) for line in pathlib.Path(path).read_text().splitlines() if line)


def keys(revision, out, containers=None):
    out = pathlib.Path(out)
    values = {}
    for line in subprocess.run([sys.executable, "-I", "-B", __file__, "plan", revision], check=True, capture_output=True, text=True).stdout.splitlines():
        name, _, value = line.partition("=")
        values[name] = value
    def openssl(*arguments):
        subprocess.run(("openssl",) + arguments, check=True, capture_output=True)
    def authority(directory, subject):
        directory.mkdir(parents=True, exist_ok=True)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=" + subject,
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
                "-keyout", str(directory / "ca-key.pem"), "-out", str(directory / "ca.pem"))
    def issued(ca, directory, name, usage, also=()):
        directory.mkdir(parents=True, exist_ok=True)
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + name, "-keyout", str(directory / "key.pem"), "-out", str(directory / "request.pem"))
        (directory / "extensions").write_text("subjectAltName=%s\nextendedKeyUsage=%s\nbasicConstraints=critical,CA:FALSE\n" % (",".join("DNS:" + n for n in (name,) + tuple(also)), usage))
        openssl("x509", "-req", "-in", str(directory / "request.pem"), "-CA", str(ca / "ca.pem"), "-CAkey", str(ca / "ca-key.pem"), "-CAcreateserial",
                "-days", "2", "-extfile", str(directory / "extensions"), "-out", str(directory / "cert.pem"))
        for used in ("request.pem", "extensions"):
            (directory / used).unlink()
    (out / "peer").mkdir(parents=True, exist_ok=True)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=mx.peer.test",
            "-keyout", str(out / "peer" / "key.pem"), "-out", str(out / "peer" / "cert.pem"))
    # The engine's own certificate, for the name the revision gives the server, from a test authority of this run:
    # Mail verifies it as any client would. It also carries the two names under which the binding below says the
    # transport and the store are reached on the engine's network: Mail's own mail client (src/net.rs) connects to
    # the name of an approved destination and verifies the certificate for that same name, so a certificate for the
    # host name alone would be refused there (PRD 0093, piece 8c-9).
    authority(out / "engine-ca", "mail-engine-a-test engine authority")
    issued(out / "engine-ca", out / "tls", values["PLAN_HOSTNAME"], "serverAuth",
           ("postfix", "dovecot") + ((containers + "-postfix-1", containers + "-dovecot-1") if containers else ()))
    # The PostgreSQL of the live cases, for the Mail binary, which verifies its database's certificate (helm-mail.sh).
    issued(out / "engine-ca", out / "database", "db", "serverAuth")
    # The control link (PRD 0093 order step 8, 8c): a second authority of this run issues one certificate to each
    # agent and one to Mail. Each agent's operator secret holds its own key, its certificate and the authority's
    # certificate; Mail's binding holds its own. "stranger" is from the same authority under another name, and
    # "outsider" from an authority no agent knows: the runner shows that an agent answers neither.
    authority(out / "control-ca", "mail-engine-a-test control authority")
    for program in PROGRAMS:
        issued(out / "control-ca", out / "agent" / program, "%s.agent.mail-engine-a.internal" % program, "serverAuth")
        shutil.copyfile(out / "control-ca" / "ca.pem", out / "agent" / program / "ca.pem")
    issued(out / "control-ca", out / "control" / "mail", "mail.control.mail-engine-a.internal", "clientAuth")
    issued(out / "control-ca", out / "control" / "stranger", "stranger.control.mail-engine-a.internal", "clientAuth")
    authority(out / "outsider-ca", "mail-engine-a-test unknown authority")
    issued(out / "outsider-ca", out / "control" / "outsider", "mail.control.mail-engine-a.internal", "clientAuth")
    # Mail's binding to this deployment: operator configuration, read by Mail from one directory. The second one names
    # the workloads by their containers: a Mail that is on the networks of two installations tells them apart by that.
    names = {"binding": "%s"}
    if containers:
        names["binding-by-container"] = containers + "-%s-1"
    for directory, name in names.items():
        binding = out / directory
        binding.mkdir(parents=True, exist_ok=True)
        (binding / "binding.json").write_text(json.dumps({"version": 1, "hostname": values["PLAN_HOSTNAME"], "transport": name % "postfix", "store": name % "dovecot",
                                                          "filter": name % "rspamd", "resolver": values["PLAN_RESOLVER"]}))
        shutil.copyfile(out / "control-ca" / "ca.pem", binding / "agent-ca.pem")
        shutil.copyfile(out / "engine-ca" / "ca.pem", binding / "engine-ca.pem")
        shutil.copyfile(out / "control" / "mail" / "cert.pem", binding / "client-cert.pem")
        shutil.copyfile(out / "control" / "mail" / "key.pem", binding / "client-key.pem")
    (out / "dkim").mkdir(parents=True, exist_ok=True)
    wanted = [(out / "dkim", pair.split(":")[1]) for pair in filter(None, values["PLAN_DKIM"].split(","))]
    # The peer signs its own mail, so that the filter has a signature to verify (owner decision 12).
    for directory, selector in wanted + [(out / "peer", PEER_SELECTOR)]:
        openssl("genrsa", "-out", str(directory / (selector + ".key")), "2048")
        openssl("rsa", "-in", str(directory / (selector + ".key")), "-pubout", "-outform", "DER", "-out", str(directory / (selector + ".pub.der")))


def revision_hash(directory):
    """One hash over every file of the revision, by its path."""
    digest = hashlib.sha256()
    directory = pathlib.Path(directory)
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        data = path.read_bytes()
        digest.update(("%s\0%d\0" % (path.relative_to(directory).as_posix(), len(data))).encode() + data)
    return digest.hexdigest()


def volume(program):
    """Runs as root in a helper container with the program's revision volume at /volume, its operator secret at
    /secret, its agent's secret at /agent-secret, the revision at /input, the run's test keys at /keys and the
    repository at /mail. This is the operator restoring a revision into the volume before the first start: the
    agent finds it in force and starts the program with it, as revision 0. Every later revision comes from Mail
    through the agent. No key is put into the revision volume."""
    profile = json.loads(pathlib.Path("/mail/deploy/engine-a/hardening.json").read_text())["workloads"][program]
    uid, gid = profile["user"], profile["group"]
    # The revision is named by the hash the renderer gives it, which its writer leaves beside the three directories.
    named = pathlib.Path("/input/revision.sha256")
    name = named.read_text().strip() if named.is_file() else revision_hash("/input")
    if not re.fullmatch(r"[0-9a-f]{64}", name):
        fail("revision.sha256 is not one SHA-256")
    source = pathlib.Path("/input", program)
    for path in sorted(source.rglob("*")):
        mode = path.stat().st_mode & 0o7777
        if path.is_symlink() or not (path.is_dir() or path.is_file()) or mode != (0o755 if path.is_dir() else FILE_MODES[program]):
            fail("%s/%s has mode %o; the renderer's writer stages a %s file of %s as %o and a directory as 755"
                 % (program, path.relative_to(source), mode, "regular", program, FILE_MODES[program]))
    target = pathlib.Path("/volume/revisions", name)
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target / program)
    if pathlib.Path("/volume/secrets").exists():
        fail("the revision volume of %s holds a secrets directory" % program)
    # Postfix refuses a configuration that anyone but root could have written; its own processes read it as postfix.
    # The other two programs read their files as the user of their image. The modes are the writer's.
    for path in [pathlib.Path("/volume"), pathlib.Path("/volume/revisions"), target] + sorted(target.rglob("*")):
        os.chown(path, uid, gid)
        os.chmod(path, 0o755 if path.is_dir() else FILE_MODES[program])
    link = pathlib.Path("/volume/current.new")
    if link.is_symlink():
        link.unlink()
    link.symlink_to("revisions/" + name)
    os.rename(link, "/volume/current")   # one step: a reader sees the old revision or the new one, never half of one
    # The operator secret of this workload: its keys and nothing else, readable by the workload's user only.
    mount, path = SECRETS[program]
    if [m["path"] for m in profile["mounts"] if m["kind"] == "secret" and m["path"] != AGENT_SECRET] != [path]:
        fail("the profile does not give %s the one operator secret %s at %s" % (program, mount, path))
    secret, kind = pathlib.Path("/secret"), path.rsplit("/", 1)[1]
    if not secret.is_dir():   # on Kubernetes the operator secret is a Secret, made by "secret-manifests"
        print("STAGED %s revision %s" % (program, name))
        return
    def fill(secret, source, names=None):
        for old in secret.iterdir():
            old.unlink()
        for found in sorted(source.iterdir()):
            if found.suffix in (".pem", ".key") and (names is None or found.name in names):
                shutil.copyfile(found, secret / found.name)
                os.chown(secret / found.name, uid, gid)
                os.chmod(secret / found.name, 0o400)
        os.chown(secret, uid, gid)
        os.chmod(secret, 0o500)
    fill(secret, pathlib.Path("/keys", kind))
    # The agent's own key, its certificate and the control authority's certificate, in the workload's second secret.
    if [m["path"] for m in profile["mounts"] if m["kind"] == "secret" and m["path"] == AGENT_SECRET] != [AGENT_SECRET]:
        fail("the profile does not give %s the agent's secret at %s" % (program, AGENT_SECRET))
    if not pathlib.Path("/agent-secret").is_dir():
        fail("the agent's secret of %s is not mounted at /agent-secret" % program)
    fill(pathlib.Path("/agent-secret"), pathlib.Path("/keys/agent", program), AGENT_FILES)
    print("STAGED %s revision %s, %d test keys in its operator secret %s and the agent's %d in %s-agent"
          % (program, name, len(list(secret.iterdir())), mount, len(AGENT_FILES), program))


def empty(program):
    """Runs as root in a helper container with the program's revision volume at /volume: the volume is replaced by
    an empty one, as a new volume is when a workload is given one (PRD 0093, piece 8c-20). Nothing of it is kept:
    no revision, no link. It belongs to the workload's user, as the volume does that "volume" fills. No other
    volume of the workload is mounted here. "restore" empties each volume of an installation the same way (E-22)."""
    profile = json.loads(pathlib.Path("/mail/deploy/engine-a/hardening.json").read_text())["workloads"][program]
    root = pathlib.Path("/volume")
    for path in sorted(root.iterdir()):
        if path.is_symlink() or not path.is_dir():
            path.unlink()
        else:
            shutil.rmtree(path)
    if any(root.iterdir()):
        fail("the revision volume of %s is not empty" % program)
    os.chown(root, profile["user"], profile["group"])
    os.chmod(root, 0o755)


def space(program, message_bytes):
    """Runs in a helper container with each volume of the program at the path the profile gives it."""
    profile = json.loads(pathlib.Path("/mail/deploy/engine-a/hardening.json").read_text())["workloads"][program]
    for mount in profile["mounts"]:
        if "min_free_mib" not in mount:
            continue
        status = os.statvfs(mount["path"])
        free = status.f_bavail * status.f_frsize
        needed = max(mount["min_free_mib"] * 1048576, int(message_bytes) * 3 // 2)
        if free < needed:
            fail("the volume %s has %d MiB free; the profile declares %d MiB, and Postfix takes no mail with less than one "
                 "and a half times the maximum message size (%s bytes)" % (mount["name"], free // 1048576, mount["min_free_mib"], message_bytes))
        print("SPACE %s has %d MiB free, at least the %d MiB the profile declares and one and a half times the maximum message size"
              % (mount["name"], free // 1048576, mount["min_free_mib"]))


def zone(plan_path, secrets, out, transport_address, peer_address, mail_address=None):
    import base64
    values = read_plan(plan_path)
    def key(path):
        return "v=DKIM1; k=rsa; p=" + base64.b64encode(pathlib.Path(path).read_bytes()).decode()
    # The peer publishes what a careful domain publishes: who may send for it, its signing key, and a reject policy.
    # forged.test publishes that nobody sends for it, and the same policy: mail in its name fails SPF and DMARC.
    # The live cases hand mail to the transport from Mail's own test container, in the peer's name (the engine
    # interface's "receive" is mail from another server): that one address is a sender of peer.test too.
    senders = " ".join("ip4:" + address for address in [peer_address] + ([mail_address] if mail_address else []))
    records = {values["PLAN_HOSTNAME"]: {"A": [transport_address]},
               PEER: {"MX": [[10, "mx.peer.test"]], "TXT": ["v=spf1 %s -all" % senders]},
               "mx.peer.test": {"A": [peer_address], "TXT": ["v=spf1 %s -all" % senders]},
               "_dmarc." + PEER: {"TXT": ["v=DMARC1; p=reject"]},
               "%s._domainkey.%s" % (PEER_SELECTOR, PEER): {"TXT": [key(pathlib.Path(secrets, "peer", PEER_SELECTOR + ".pub.der"))]},
               FORGED: {"TXT": ["v=spf1 -all"]}, "_dmarc." + FORGED: {"TXT": ["v=DMARC1; p=reject"]},
               # doubtful.test: spam at medium sensitivity and not at low, for the live case that changes the sensitivity (E-8).
               DOUBTFUL: {"TXT": ["v=spf1 ?all"]}, "_dmarc." + DOUBTFUL: {"TXT": ["v=DMARC1; p=quarantine"]}}
    domains = values["PLAN_DOMAINS"].split(",")
    for domain in domains:
        records.setdefault(domain, {})["MX"] = [[10, values["PLAN_HOSTNAME"]]]
    for pair in filter(None, values["PLAN_DKIM"].split(",")):
        domain, selector = pair.split(":")
        records["%s._domainkey.%s" % (selector, domain)] = {"TXT": [key(pathlib.Path(secrets, "dkim", selector + ".pub.der"))]}
    # The contract fixtures give a domain first one key and then another: every test key is published under every hosted domain.
    for public in sorted(pathlib.Path(secrets, "dkim").glob("*.pub.der")):
        for domain in domains:
            records.setdefault("%s._domainkey.%s" % (public.name[:-len(".pub.der")], domain), {"TXT": [key(public)]})
    zones = set(domains) | {PEER, FORGED, DOUBTFUL, UNREACHABLE}
    # The domains of the fixture's blocked senders are zones with no record: they publish nothing, so the filter has
    # nothing against their mail, and what files it is the recipient's lists alone.
    senders, kept = pathlib.Path(plan_path).with_name("senders.txt"), set(zones)
    for line in senders.read_text().splitlines() if senders.is_file() else []:
        if line.strip() and not line.startswith("#"):
            domain = line.split()[0].rsplit("@", 1)[-1]
            if not DOMAIN.match(domain) or any(domain == z or domain.endswith("." + z) or z.endswith("." + domain) for z in kept):
                fail("the sender list names %s, which is not a synthetic domain of its own" % domain)
            zones.add(".".join(domain.split(".")[-2:]))
    zones = sorted(zones)
    if not all(DOMAIN.match(z) for z in zones):
        fail("the test resolver serves synthetic .test zones only")
    temporary = pathlib.Path(out + ".tmp")
    temporary.write_text(json.dumps({"zones": zones, "failing": [UNREACHABLE], "records": records}, indent=1, sort_keys=True))
    os.rename(temporary, out)
    print("ZONES %s" % " ".join(zones))


def links(root, revision):
    """Where the rendered transport connects, against the links the definitions open."""
    profile = json.loads(pathlib.Path(root, "deploy/engine-a/hardening.json").read_text())
    wanted = sorted((link["to"], link["port"]) for link in profile["network"]["links"] if link["from"] == "postfix")
    if any(link["from"] != "postfix" for link in profile["network"]["links"]):
        fail("the profile holds a link that does not start at the transport; this check reads only the transport's configuration")
    text = "".join((pathlib.Path(revision) / "postfix" / name).read_text() for name in ("main.cf", "master.cf"))
    found = sorted({(host, int(port)) for host, port in re.findall(r"\binet:([A-Za-z0-9.-]+):(\d+)", text)})
    if found != wanted:
        fail("the revision connects to %s; the profile's links are %s. The renderer must be given the workloads' names "
             "as the definitions carry them (postfix, dovecot, rspamd)." % (found, wanted))
    for program in ("dovecot", "rspamd"):
        other = "".join(p.read_text(errors="replace") for p in sorted((pathlib.Path(revision) / program).rglob("*")) if p.is_file())
        if re.search(r"\binet:[A-Za-z0-9.-]+:\d+|\b(postfix|dovecot|rspamd):\d+", other):
            fail("the configuration of %s names another workload; the profile has no link that starts there" % program)
    print("PASS the revision connects to the other workloads by the names and ports of the profile's links and by nothing "
          "else: %s" % ", ".join("%s:%d" % item for item in found))


def secret_manifests(secrets, namespace):
    """The Secrets the chart names, mail-engine-a-MOUNT for each operator secret of the profile, with the run's test keys."""
    import base64
    items = []
    for program in PROGRAMS:
        mount, path = SECRETS[program]
        data = {found.name: base64.b64encode(found.read_bytes()).decode() for found in sorted(pathlib.Path(secrets, path.rsplit("/", 1)[1]).iterdir())
                if found.suffix in (".pem", ".key")}
        items.append({"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": "mail-engine-a-" + mount, "namespace": namespace}, "data": data})
        agent = {name: base64.b64encode(pathlib.Path(secrets, "agent", program, name).read_bytes()).decode() for name in AGENT_FILES}
        items.append({"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": "mail-engine-a-%s-agent" % program, "namespace": namespace}, "data": agent})
    print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))


def verdict(subject, *expected):
    """The filter writes one line for each message it scored. The harness's messages carry their subject in their
    Message-ID, which that line holds."""
    lines = [l for l in sys.stdin.read().splitlines() if "id: <%s@" % subject in l and "(default:" in l]
    if len(lines) != 1:
        fail("the filter's log holds %d verdicts for %s, not one" % (len(lines), subject))
    found = re.search(r"\(default: \S \(([^)]*)\): \[(-?[\d.]+)/(-?[\d.]+)\] \[(.*)\]\)", lines[0])
    if not found:
        fail("the filter's verdict for %s is not in the form the harness reads: %s" % (subject, lines[0][:300]))
    symbols = {name: float(score) for name, score in re.findall(r"([A-Z][A-Z0-9_]*)\((-?[\d.]+)\)", found.group(4))}
    missing = [name for name in expected if name not in symbols]
    if missing:
        fail("the filter's verdict for %s lacks %s: %s" % (subject, ", ".join(missing), found.group(4)[:300]))
    print("VERDICT %s: %s, score %s of %s, %s" % (subject, found.group(1), found.group(2), found.group(3),
                                                 " ".join("%s=%g" % item for item in sorted(symbols.items()))))


def running(root, record_path):
    sys.path.insert(0, str(pathlib.Path(root, "tools/engine")))
    import images
    data = images.load(root)
    record = images.parse_json(pathlib.Path(record_path).read_text())
    errors = images.verify(data) + images.record_errors(data, record)
    expected = images.references(data["lock"], record)
    seen = {}
    for line in sys.stdin.read().splitlines():
        program, reference, image = line.split()
        seen[program] = (reference, image)
    for program in PROGRAMS:
        reference, image = seen.get(program, (None, None))
        want = expected[program]
        source = "the run's image record" if data["lock"]["images"][program]["state"] == "test-built" else "the lock"
        if reference != want:
            errors.append("%s runs from %s, %s gives %s" % (program, reference, source, want))
        elif image != want.split("@")[1]:
            errors.append("%s: the runtime reports the image %s, %s gives %s" % (program, image, source, want.split("@")[1]))
        else:
            print("RUNNING %s %s (%s)" % (program, want, source))
    for error in errors:
        print("ERROR " + error)
    if errors:
        fail("%d running workloads are not the images of the lock and the image record (PRD 0093 E-3)" % len(errors))
    print("PASS the digest of every running workload, read from the runtime, is the one in the lock or the run's image record (PRD 0093 E-3)")


def isolation(network_path, queries_path, zone_path):
    containers = json.load(sys.stdin)
    network = json.loads(pathlib.Path(network_path).read_text())[0]
    zones = json.loads(pathlib.Path(zone_path).read_text())["zones"]
    errors = []
    if network.get("Internal") is not True:
        errors.append("the network %s is not internal" % network.get("Name"))
    names = sorted(c["Name"].lstrip("/") for c in containers)
    attached = sorted(c["Name"] for c in network.get("Containers", {}).values())
    if attached != names:
        errors.append("the network holds %s, the run started %s" % (attached, names))
    for container in containers:
        name, host, settings = container["Name"].lstrip("/"), container["HostConfig"], container["NetworkSettings"]
        published = [port for port, bindings in (settings.get("Ports") or {}).items() if bindings]
        if host.get("PortBindings") or host.get("PublishAllPorts") or published:
            errors.append("%s publishes a port: %s %s" % (name, host.get("PortBindings"), published))
        if sorted(settings.get("Networks") or {}) != [network["Name"]] or host.get("NetworkMode") != network["Name"]:
            errors.append("%s is on %s, not only on %s" % (name, sorted(settings.get("Networks") or {}), network["Name"]))
    subnets = [given.get("Subnet") for given in (network.get("IPAM") or {}).get("Config") or []]
    own = REVERSE_SECOND if subnets == ["198.51.100.0/24"] else REVERSE
    answered, outside, probes, reverse = {}, [], 0, 0
    for line in pathlib.Path(queries_path).read_text().splitlines():
        entry = json.loads(line)
        name = entry["name"] or ""
        if any(name == z or name.endswith("." + z) for z in zones):
            answered[entry["rcode"]] = answered.get(entry["rcode"], 0) + 1
        elif name == PROBE and entry["rcode"] == "REFUSED" and not entry["answers"]:
            probes += 1   # the smoke case that shows the resolver refuses a name outside its zones
        elif own.match(name) and entry["rcode"] == "REFUSED" and not entry["answers"]:
            reverse += 1
        else:
            outside.append("%s %s from %s (%s)" % (entry["type"], name, entry["from"], entry["rcode"]))
            if entry["rcode"] != "REFUSED" or entry["answers"]:
                errors.append("the resolver answered a query outside the synthetic zones: %s" % outside[-1])
    for query in sorted(set(outside)):
        print("OUTSIDE %s" % query)
    if outside:
        errors.append("%d queries asked for a name outside the synthetic zones %s" % (len(outside), ", ".join(zones)))
    if not answered.get("NOERROR"):
        errors.append("the query log holds no answered query, so it shows nothing")
    for error in errors:
        print("ERROR " + error)
    if errors:
        fail("%d departures from the isolation of the test network" % len(errors))
    print("PASS %d containers, each on the internal network %s only, none with a published port; the resolver was asked "
          "%d times for names in %s, and otherwise only %d times by the harness's own probe and %d times for the name of "
          "an address of the test network or of a pod of the K3s leg, all of which it refused"
          % (len(containers), network["Name"], sum(answered.values()), ", ".join(zones), probes, reverse))


AGENT_PROCESS = "fp-mail-engine-agent"[:15]   # as the kernel names the process
CAPABILITY_BITS = {"CHOWN": 0, "DAC_OVERRIDE": 1, "FOWNER": 3, "SETGID": 6, "SETUID": 7}


def profile(root, status_directory):
    recorded = json.loads(pathlib.Path(root, "deploy/engine-a/hardening.json").read_text())["workloads"]
    containers = {c["Config"]["Labels"].get("com.docker.compose.service"): c for c in json.load(sys.stdin)}
    errors, measured = [], {}
    for program in PROGRAMS:
        want, container = recorded[program], containers.get(program)
        if container is None:
            errors.append("%s: no such workload" % program)
            continue
        host = container["HostConfig"]
        status = dict(line.split(":", 1) for line in pathlib.Path(status_directory, program + ".status").read_text().splitlines() if ":" in line)
        processes = [line.split(None, 2) for line in pathlib.Path(status_directory, program + ".processes").read_text().splitlines()[1:] if line.strip()]
        mask = sum(1 << CAPABILITY_BITS[c] for c in want["capabilities_added"])
        scratch = {m["path"]: "size=%dm,mode=%s,uid=%d,gid=%d" % (m["size_mib"], m["mode"], m["uid"], m["gid"]) for m in want["mounts"] if m["kind"] == "scratch"}
        mounts = sorted((m["Destination"], m["Type"], m["RW"]) for m in container["Mounts"])
        wanted_mounts = sorted((m["path"], "volume", not m["read_only"]) for m in want["mounts"] if m["kind"] != "scratch")
        found = {
            "user": container["Config"]["User"], "read_only_root": host["ReadonlyRootfs"], "privileged": host["Privileged"],
            "capabilities_dropped": host["CapDrop"], "capabilities_added": sorted(c[4:] if c.startswith("CAP_") else c for c in host["CapAdd"] or []),
            "no_new_privileges": status["NoNewPrivs"].strip() == "1" and "no-new-privileges:true" in (host["SecurityOpt"] or []),
            "process_1_uid": int(status["Uid"].split()[1]), "effective_capabilities": int(status["CapEff"], 16),
            "bounding_capabilities": int(status["CapBnd"], 16), "seccomp_filter": status["Seccomp"].strip() == "2",
            "memory_mib": host["Memory"] // 1048576, "cpu_millis": host["NanoCpus"] // 1000000, "pids": host["PidsLimit"],
            "scratch": host["Tmpfs"], "mounts": mounts,
            "process_users": sorted({int(p[0]) for p in processes}),
            "root_processes": sorted({p[2] for p in processes if p[0] == "0"}),
        }
        expected = {
            "user": "%d:%d" % (want["user"], want["group"]), "read_only_root": True, "privileged": False,
            "capabilities_dropped": ["ALL"], "capabilities_added": want["capabilities_added"], "no_new_privileges": True,
            "process_1_uid": want["user"], "effective_capabilities": mask, "bounding_capabilities": mask, "seccomp_filter": True,
            "memory_mib": want["limits"]["memory_mib"], "cpu_millis": want["limits"]["cpu_millis"], "pids": want["limits"]["pids"],
            "scratch": scratch, "mounts": wanted_mounts,
            # Postfix: the agent, the start script that waits for the master process, and the master process are root,
            # and every other process is postfix (995). The others: one user, the agent included.
            "process_users": [0, 995] if program == "postfix" else [want["user"]],
            "root_processes": [AGENT_PROCESS, "master", "postfix-script"] if program == "postfix" else [],
        }
        for key in expected:
            if found[key] != expected[key]:
                errors.append("%s: the runtime reports %s %r, the profile says %r" % (program, key, found[key], expected[key]))
        measured[program] = found
        print("MEASURED %s user %s, process users %s, read-only root %s, capabilities in force %s, no new privileges %s, "
              "seccomp filter %s, limits %d MiB / %d millicpu / %d processes" % (
                  program, found["user"], found["process_users"], found["read_only_root"],
                  ",".join(c for c, bit in sorted(CAPABILITY_BITS.items()) if found["bounding_capabilities"] >> bit & 1) or "none",
                  found["no_new_privileges"], found["seccomp_filter"], found["memory_mib"], found["cpu_millis"], found["pids"]))
    pathlib.Path(status_directory, "profile.json").write_text(json.dumps(measured, indent=1, sort_keys=True))
    for error in errors:
        print("ERROR " + error)
    if errors:
        fail("%d differences between the running workloads and the recorded hardening profile (PRD 0093 E-23)" % len(errors))
    print("PASS the three workloads run under the recorded hardening profile, as the runtime itself reports it (PRD 0093 E-23, on Compose)")


def quantity(text, kind):
    """A Kubernetes quantity as the API gives it back ("500m", "1", "256Mi", "1Gi"), in millicpu or in MiB."""
    text = str(text)
    if kind == "cpu":
        return int(text[:-1]) if text.endswith("m") else float(text) * 1000
    for suffix, factor in (("Ki", 1 / 1024), ("Mi", 1), ("Gi", 1024)):
        if text.endswith(suffix):
            return int(text[:-2]) * factor
    return int(text) / 1048576


EXCEPTIONS = {"postfix": ["postfix-capabilities", "postfix-root-parent"], "dovecot": [], "rspamd": []}


def profile_k3s(root, status_directory):
    """The Helm leg's counterpart of profile: the pods as the cluster admitted them ("kubectl get pods -o json" of the
    engine's namespace, on standard input) and as the node runs them (each pod's /proc/1/status and /proc/1/mountinfo,
    read inside the pod, and the "UID COMMAND" of every process of its container, read by the node), against the
    recorded profile. The profile's limit on the number of processes has no setting of a pod and is not compared, nor
    are the size, mode and owner of a memory file system as the runtime mounts it."""
    recorded = json.loads(pathlib.Path(root, "deploy/engine-a/hardening.json").read_text())["workloads"]
    pods = {pod["metadata"]["name"]: pod for pod in json.load(sys.stdin)["items"]}
    errors, measured = [], {}
    if sorted(pods) != sorted("mail-engine-a-%s-0" % program for program in PROGRAMS):
        errors.append("the engine's namespace holds the pods %s, not exactly one for each program" % ", ".join(sorted(pods)))
    listed = {program: sorted(exception["id"] for exception in recorded[program]["exceptions"]) for program in PROGRAMS}
    if listed != EXCEPTIONS:
        errors.append("the profile lists the exceptions %r, not the two of Postfix and no others" % listed)
    for program in PROGRAMS:
        want, pod = recorded[program], pods.get("mail-engine-a-%s-0" % program)
        if pod is None:
            errors.append("%s: no such pod" % program)
            continue
        spec = pod["spec"]
        containers = spec.get("containers") or []
        if len(containers) != 1 or spec.get("ephemeralContainers"):
            errors.append("%s: the pod does not hold exactly one container" % program)
            continue
        context, container = spec.get("securityContext") or {}, containers[0]
        security = container.get("securityContext") or {}
        capabilities = security.get("capabilities") or {}
        limits = (container.get("resources") or {}).get("limits") or {}
        volumes = {volume["name"]: volume for volume in spec.get("volumes") or []}

        def kind(volume):
            if "persistentVolumeClaim" in volume:
                return "claim"
            if "secret" in volume:
                return "secret"
            if "emptyDir" in volume and (volume["emptyDir"] or {}).get("medium") == "Memory":
                return "scratch %d MiB" % quantity(volume["emptyDir"].get("sizeLimit", 0), "memory")
            if "emptyDir" in volume:
                return "agent"
            return "another kind: " + ",".join(sorted(set(volume) - {"name"}))
        status = dict(line.split(":", 1) for line in pathlib.Path(status_directory, program + ".status").read_text().splitlines() if ":" in line)
        processes = [line.split(None, 1) for line in pathlib.Path(status_directory, program + ".processes").read_text().splitlines() if line.strip()]
        writable = {}
        for line in pathlib.Path(status_directory, program + ".mountinfo").read_text().splitlines():
            fields = line.split()
            if len(fields) > 5:
                writable[fields[4]] = "ro" not in fields[5].split(",")   # a later line is the mount on top
        mask = sum(1 << CAPABILITY_BITS[c] for c in want["capabilities_added"])
        wanted_mounts = sorted((m["path"], "scratch %d MiB" % m["size_mib"] if m["kind"] == "scratch" else {"secret": "secret", "agent": "agent"}.get(m["kind"], "claim"),
                                m["kind"] == "scratch" or not m["read_only"]) for m in want["mounts"])
        found = {
            "user": "%s:%s" % (context.get("runAsUser"), context.get("runAsGroup")), "volume_group": context.get("fsGroup"),
            "run_as_non_root": context.get("runAsNonRoot") is True, "seccomp_profile": (context.get("seccompProfile") or {}).get("type"),
            "host_namespaces": sorted(key for key in ("hostNetwork", "hostPID", "hostIPC") if spec.get(key)),
            "service_account_token": spec.get("automountServiceAccountToken"),
            "container_settings": sorted(security), "read_only_root": security.get("readOnlyRootFilesystem") is True,
            "privileged": bool(security.get("privileged")), "privilege_escalation": security.get("allowPrivilegeEscalation"),
            "capabilities_dropped": capabilities.get("drop"), "capabilities_added": sorted(capabilities.get("add") or []),
            "memory_mib": quantity(limits.get("memory", 0), "memory"), "cpu_millis": quantity(limits.get("cpu", 0), "cpu"),
            "mounts": sorted((m["mountPath"], kind(volumes.get(m["name"], {})), not m.get("readOnly", False)) for m in container.get("volumeMounts") or []),
            "no_new_privileges": status["NoNewPrivs"].strip() == "1", "process_1_uid": int(status["Uid"].split()[1]),
            "effective_capabilities": int(status["CapEff"], 16), "bounding_capabilities": int(status["CapBnd"], 16),
            "seccomp_filter": status["Seccomp"].strip() == "2",
            "process_users": sorted({int(p[0]) for p in processes}), "root_processes": sorted({p[1] for p in processes if p[0] == "0"}),
            "root_writable": writable.get("/"), "mounted_writable": sorted((path, writable.get(path)) for path, _, _ in wanted_mounts),
        }
        expected = {
            "user": "%d:%d" % (want["user"], want["group"]), "volume_group": want["volume_group"],
            "run_as_non_root": want["user"] != 0, "seccomp_profile": "RuntimeDefault", "host_namespaces": [], "service_account_token": False,
            "container_settings": ["allowPrivilegeEscalation", "capabilities", "privileged", "readOnlyRootFilesystem"], "read_only_root": True,
            "privileged": False, "privilege_escalation": False, "capabilities_dropped": ["ALL"], "capabilities_added": want["capabilities_added"],
            "memory_mib": want["limits"]["memory_mib"], "cpu_millis": want["limits"]["cpu_millis"], "mounts": wanted_mounts,
            "no_new_privileges": True, "process_1_uid": want["user"], "effective_capabilities": mask, "bounding_capabilities": mask, "seccomp_filter": True,
            # As on Compose: in the transport the agent, the start script and the master process are root and every
            # other process is postfix (995); the others have one user, the agent included.
            "process_users": [0, 995] if program == "postfix" else [want["user"]],
            "root_processes": [AGENT_PROCESS, "master", "postfix-script"] if program == "postfix" else [],
            "root_writable": False, "mounted_writable": sorted((path, rw) for path, _, rw in wanted_mounts),
        }
        for key in expected:
            if found[key] != expected[key]:
                errors.append("%s: the pod has %s %r, the profile says %r" % (program, key, found[key], expected[key]))
        # What departs from the platform profile, read from the pod itself, is what the profile lists as an exception.
        departs = sorted(name for name, seen in (
            ("postfix-root-parent", found["process_1_uid"] == 0 or bool(found["root_processes"]) or not found["run_as_non_root"]),
            ("postfix-capabilities", bool(found["capabilities_added"] or found["bounding_capabilities"] or found["effective_capabilities"]))) if seen)
        if departs != listed[program]:
            errors.append("%s: the pod departs from the platform profile by %r, the profile lists %r" % (program, departs, listed[program]))
        measured[program] = found
        print("MEASURED %s on K3s: user %s, volume group %s, process users %s, root processes %s, read-only root %s, capabilities in force %s, "
              "no new privileges %s, seccomp filter %s, limits %d MiB / %d millicpu, %d mounts, exceptions %s" % (
                  program, found["user"], found["volume_group"], found["process_users"], ",".join(found["root_processes"]) or "none",
                  found["root_writable"] is False and found["read_only_root"],
                  ",".join(c for c, bit in sorted(CAPABILITY_BITS.items()) if found["bounding_capabilities"] >> bit & 1) or "none",
                  found["no_new_privileges"], found["seccomp_filter"], found["memory_mib"], found["cpu_millis"], len(found["mounts"]),
                  ", ".join(departs) or "none"))
    pathlib.Path(status_directory, "profile.json").write_text(json.dumps(measured, indent=1, sort_keys=True))
    for error in errors:
        print("ERROR " + error)
    if errors:
        fail("%d differences between the pods and the recorded hardening profile (PRD 0093 E-23)" % len(errors))
    print("PASS the three pods are under the recorded hardening profile, as the cluster admitted them and as the node runs them: user, groups, "
          "seccomp, no host namespace, no service account token, a root file system that is read-only in the pod's own mount table, every "
          "capability dropped, limits, the mounts with what is writable, the users of every process; and what departs from the platform "
          "profile is the two listed exceptions of Postfix and nothing else (PRD 0093 E-23, on K3s)")


# The credentials the live cases and the contract fixtures plant (src/engine/a/live.rs, src/engine/fixtures.json).
PLANTED = re.compile(rb"synthetic-(?:[a-z0-9]+-)*(?:credential|secret|guess)\b")


def leaks(logs, accounts, secrets):
    """E-6 for the log lines. What is found is named by its kind and its place, never by its value."""
    import base64
    wanted, addresses = {}, []
    for line in pathlib.Path(accounts).read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            address, credential, _ = line.split()
            addresses.append(address.encode())
            wanted[credential.encode()] = "a credential"
            wanted[base64.b64encode(("\0%s\0%s" % (address, credential)).encode())] = "a sign-in with its credential"
    for start in range(3):   # the text at each place it can have in a group of three bytes, without the ends that depend on what is beside it
        wanted[base64.b64encode(b"x" * start + b"synthetic-credential")[4 if start else 0:-4]] = "a credential in base64"
    keys = 0
    for path in sorted(pathlib.Path(secrets).rglob("*")):
        text = path.read_bytes() if path.is_file() else b""
        if b"PRIVATE KEY-----" in text:
            body = [line.strip() for line in text.splitlines() if len(line.strip()) >= 40 and b"-----" not in line]
            keys += bool(body)
            # The first line of a key is the same for every key of its kind.
            for line in body[1:] or body: wanted[line[:40]] = "a line of a private key"
    if not addresses or not keys:
        fail("there is no credential or no private key to look for")
    named, found, size = False, [], 0
    for path in sorted(pathlib.Path(logs).iterdir()):
        text = path.read_bytes()
        size += len(text)
        if not text.strip(): found.append("%s is empty, so it shows nothing" % path.name)
        named |= any(address in text for address in addresses)
        for number, line in enumerate(text.splitlines(), 1):
            kinds = {kind for value, kind in wanted.items() if value in line}
            if PLANTED.search(line): kinds.add("a credential of a live case")
            if b"$argon2" in line.lower(): kinds.add("a credential's hash")
            if b"PRIVATE KEY" in line: kinds.add("a private key")
            found += ["%s, line %d, holds %s" % (path.name, number, kind) for kind in sorted(kinds)]
    if not named: found.append("no log names an account of the run, so the search shows nothing")
    for one in found[:20]: print("ERROR " + one, file=sys.stderr)
    if found: fail("%d places in the logs (PRD 0093 E-6)" % len(found))
    print("SEARCHED %d files, %d bytes, for %d credentials and the lines of %d private keys" % (len(list(pathlib.Path(logs).iterdir())), size, len(addresses), keys))


if __name__ == "__main__":
    command, arguments = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    commands = {"plan": (plan, 1), "keys": (keys, 2), "volume": (volume, 1), "empty": (empty, 1), "leaks": (leaks, 3), "space": (space, 2), "zone": (zone, 5), "secret-manifests": (secret_manifests, 2), "links": (links, 2), "running": (running, 2), "isolation": (isolation, 3), "profile": (profile, 2), "profile-k3s": (profile_k3s, 2)}
    commands["verdict"] = (verdict, max(1, len(arguments)))
    commands["zone"] = (zone, 6 if len(arguments) == 6 else 5)
    commands["keys"] = (keys, 3 if len(arguments) == 3 else 2)
    if command not in commands or len(arguments) != commands[command][1]:
        sys.exit("usage:" + __doc__.split("\n\n")[1])
    commands[command][0](*arguments)
