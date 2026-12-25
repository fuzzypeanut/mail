"""Helpers of the Engine A harness that need more than a shell: reading a revision directory, staging it into a
workload's revision volume, writing the test resolver's zone, and comparing what runs with the image lock.

  plan REVISION            prints, as NAME=value lines, what the harness takes from the revision it was given: the
                           host name, the hosted domains, the listener ports and the DKIM keys the filter names
  keys REVISION OUT        makes the run's test keys in OUT: a TLS key and certificate for the engine and for the
                           peer, and one DKIM key for each key the revision names. Test material; it leaves with the run.
  volume PROGRAM           copies /input/PROGRAM into /volume/revisions/HASH/PROGRAM, points /volume/current at it,
                           and puts the program's test keys beside it in /volume/secrets, owned as the profile says
  zone PLAN SECRETS OUT TRANSPORT_ADDRESS PEER_ADDRESS
                           writes the zone file of the test resolver
  running ROOT RECORD      reads "program reference image-id" lines and fails unless each is what the lock and the
                           run's image record give
  isolation NETWORK QUERIES ZONE
                           reads "docker inspect" of the run's containers and fails on a published port, a second
                           network, a network that is not internal, or a query for a name outside the synthetic zones
  profile ROOT STATUS_DIRECTORY
                           reads "docker inspect" of the three workloads and STATUS_DIRECTORY/PROGRAM.status (the
                           program's /proc/1/status) and .processes ("docker top"), and fails unless what the
                           runtime reports is the recorded hardening profile, neither looser nor different

Standard library only. Synthetic .test names only.
"""
import hashlib, json, os, pathlib, re, shutil, subprocess, sys

PROGRAMS = ("postfix", "dovecot", "rspamd")
DOMAIN = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.test\Z")
KEY_NAME = re.compile(r"[a-z0-9][a-z0-9-]*\Z")
# The only place a workload's key may be: beside the revision, in its own revision volume. The definitions of
# piece 8a mount nothing else that could hold one.
SECRETS = "/revision/secrets"
PROBE = "leak-probe.invalid"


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
    for name, text in (("postfix/main.cf", main), ("dovecot/dovecot.conf", dovecot), ("rspamd/rspamd.conf", rspamd)):
        for path in re.findall(r"(?<![\w/])/secrets/[^\s\",;]*", text):
            fail("%s names %s. The definitions of piece 8a mount no /secrets, so a workload could not read it: this "
                 "harness puts test keys in %s. See tests/engine-a/README.md, \"Plugging in the renderer\"." % (name, path, SECRETS))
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
    if len(smtp) != 1 or len(submission) != 1 or not imaps or not resolver:
        fail("the revision must have one SMTP service without sign-in, one with, an IMAP listener in TLS and one resolver address")
    if min(smtp[0], submission[0], int(imaps.group(1))) < 1024:
        fail("a listener below port 1024 cannot be opened: the profile gives no capability for it")
    keys = re.findall(r"\"([a-z0-9.-]+)\" \{\s*selector = \"([^\"]+)\";\s*path = \"([^\"]+)\";", rspamd)
    for domain, selector, path in keys:
        if not DOMAIN.match(domain) or not KEY_NAME.match(selector) or path != "%s/dkim/%s.key" % (SECRETS, selector):
            fail("the DKIM key of %s must be named by its selector and read from %s/dkim/SELECTOR.key" % (domain, SECRETS))
    print("PLAN_HOSTNAME=%s" % hostname.group(1))
    print("PLAN_DOMAINS=%s" % ",".join(domains))
    print("PLAN_SMTP_PORT=%d" % smtp[0])
    print("PLAN_SUBMISSION_PORT=%d" % submission[0])
    print("PLAN_IMAPS_PORT=%s" % imaps.group(1))
    print("PLAN_RESOLVER=%s" % resolver.group(1))
    print("PLAN_DKIM=%s" % ",".join("%s:%s" % (domain, selector) for domain, selector, _ in keys))


def read_plan(path):
    return dict(line.split("=", 1) for line in pathlib.Path(path).read_text().splitlines() if line)


def keys(revision, out):
    out = pathlib.Path(out)
    values = {}
    for line in subprocess.run([sys.executable, "-I", "-B", __file__, "plan", revision], check=True, capture_output=True, text=True).stdout.splitlines():
        name, _, value = line.partition("=")
        values[name] = value
    def openssl(*arguments):
        subprocess.run(("openssl",) + arguments, check=True, capture_output=True)
    for name, subject in (("tls", values["PLAN_HOSTNAME"]), ("peer", "mx.peer.test")):
        (out / name).mkdir(parents=True, exist_ok=True)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=" + subject,
                "-keyout", str(out / name / "key.pem"), "-out", str(out / name / "cert.pem"))
    (out / "dkim").mkdir(parents=True, exist_ok=True)
    for pair in filter(None, values["PLAN_DKIM"].split(",")):
        selector = pair.split(":")[1]
        openssl("genrsa", "-out", str(out / "dkim" / (selector + ".key")), "2048")
        openssl("rsa", "-in", str(out / "dkim" / (selector + ".key")), "-pubout", "-outform", "DER", "-out", str(out / "dkim" / (selector + ".pub.der")))


def revision_hash(directory):
    """One hash over every file of the revision, by its path."""
    digest = hashlib.sha256()
    directory = pathlib.Path(directory)
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        data = path.read_bytes()
        digest.update(("%s\0%d\0" % (path.relative_to(directory).as_posix(), len(data))).encode() + data)
    return digest.hexdigest()


def volume(program):
    """Runs as root in a helper container with the program's revision volume at /volume, the revision at /input, the
    run's test keys at /secrets and the repository at /mail. The workload itself mounts the volume read-only."""
    profile = json.loads(pathlib.Path("/mail/deploy/engine-a/hardening.json").read_text())["workloads"][program]
    uid, gid = profile["user"], profile["group"]
    name = revision_hash("/input")
    target = pathlib.Path("/volume/revisions", name)
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(pathlib.Path("/input", program), target / program)
    wanted = {"postfix": ["tls"], "dovecot": ["tls"], "rspamd": ["dkim"]}[program]
    secrets = pathlib.Path("/volume/secrets")
    if secrets.exists():
        shutil.rmtree(secrets)
    for kind in wanted:
        (secrets / kind).mkdir(parents=True)
        for path in sorted(pathlib.Path("/secrets", kind).iterdir()):
            if path.suffix in (".pem", ".key"):
                shutil.copyfile(path, secrets / kind / path.name)
    # Postfix refuses a configuration that anyone but root could have written; its own processes read it as postfix.
    # The other two programs read their files as the user of their image. A key is readable by its program only.
    for path in [pathlib.Path("/volume"), pathlib.Path("/volume/revisions")] + sorted(target.rglob("*")) + [target] + sorted(secrets.rglob("*")) + [secrets]:
        os.chown(path, uid, gid)
        if path.is_dir():
            os.chmod(path, 0o755 if secrets not in path.parents and path != secrets else 0o500)
        else:
            # 0640 and not 0440: the volume is mounted read-only anyway, and Pigeonhole gives the directories it makes
            # for a mailbox the mode of the script it runs, so a script without the owner's write bit yields a
            # mailbox directory its owner cannot write to.
            os.chmod(path, 0o400 if secrets in path.parents else 0o644 if program == "postfix" else 0o640)
    link = pathlib.Path("/volume/current.new")
    if link.is_symlink():
        link.unlink()
    link.symlink_to("revisions/" + name)
    os.rename(link, "/volume/current")   # one step: a reader sees the old revision or the new one, never half of one
    print("STAGED %s revision %s" % (program, name))


def zone(plan_path, secrets, out, transport_address, peer_address):
    import base64
    values = read_plan(plan_path)
    records = {values["PLAN_HOSTNAME"]: {"A": [transport_address]}, "peer.test": {"MX": [[10, "mx.peer.test"]]},
               "mx.peer.test": {"A": [peer_address]}}
    domains = values["PLAN_DOMAINS"].split(",")
    for domain in domains:
        records.setdefault(domain, {})["MX"] = [[10, values["PLAN_HOSTNAME"]]]
    for pair in filter(None, values["PLAN_DKIM"].split(",")):
        domain, selector = pair.split(":")
        public = base64.b64encode(pathlib.Path(secrets, "dkim", selector + ".pub.der").read_bytes()).decode()
        records["%s._domainkey.%s" % (selector, domain)] = {"TXT": ["v=DKIM1; k=rsa; p=" + public]}
    zones = sorted(set(domains) | {"peer.test"})
    if not all(DOMAIN.match(z) for z in zones):
        fail("the test resolver serves synthetic .test zones only")
    temporary = pathlib.Path(out + ".tmp")
    temporary.write_text(json.dumps({"zones": zones, "records": records}, indent=1, sort_keys=True))
    os.rename(temporary, out)
    print("ZONES %s" % " ".join(zones))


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
    answered, outside, probes = {}, [], 0
    for line in pathlib.Path(queries_path).read_text().splitlines():
        entry = json.loads(line)
        name = entry["name"] or ""
        if any(name == z or name.endswith("." + z) for z in zones):
            answered[entry["rcode"]] = answered.get(entry["rcode"], 0) + 1
        elif name == PROBE and entry["rcode"] == "REFUSED" and not entry["answers"]:
            probes += 1   # the smoke case that shows the resolver refuses a name outside its zones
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
          "%d times for names in %s, and otherwise only %d times by the harness's own probe, which it refused"
          % (len(containers), network["Name"], sum(answered.values()), ", ".join(zones), probes))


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
            # Postfix: the master process is root and every other process is postfix (995). The others: one user.
            "process_users": [0, 995] if program == "postfix" else [want["user"]],
            "root_processes": ["master"] if program == "postfix" else [],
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


if __name__ == "__main__":
    command, arguments = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    commands = {"plan": (plan, 1), "keys": (keys, 2), "volume": (volume, 1), "zone": (zone, 5), "running": (running, 2), "isolation": (isolation, 3), "profile": (profile, 2)}
    if command not in commands or len(arguments) != commands[command][1]:
        sys.exit("usage:" + __doc__.split("\n\n")[1])
    commands[command][0](*arguments)
