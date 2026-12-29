"""The reachability test of PRD 0093 E-20 for the Engine A harness: "A test fails if any mail port is reachable from
outside the private network." Test code only. tests/engine-a/reach.sh drives it; the modes:

  static FILE...       each FILE is a Compose definition as JSON (comment lines allowed before it): no service has a
                       published port or the host's network, and every network is internal
  plan MODE DIRECTORY  writes, from DIRECTORY/inspect.json (docker inspect of the run's containers) and
                       DIRECTORY/addresses.json (the host's own addresses), what each vantage point is to ask:
                       ask-outside.json and ask-host.json. MODE is baseline, compose or k3s; further arguments are
                       the ports of the revision, and for k3s the node's address and the ports the cluster declares
  probe                reads {"targets": [[address, port], ...]} and prints which of them took a TCP connection, with
                       what was said first, and this network namespace's own IPv4 addresses. Run once in a container
                       outside the run's network and once in the host's network namespace
  judge MODE DIRECTORY reads what both vantage points found and fails when a mail port answered

A mail port is: the ports mail is spoken on by registration (25, 465, 587, 2525, 110, 995, 143, 993, 4190), the
listeners of the revision under test, the engine's internal links (2424, 12345, 11332) and the agents' control port
(2610), every port a container of the run declares, and every host port Docker says a container of the run is
bound to. IPv4 only, like the rest of the harness.
"""
import concurrent.futures, errno, fcntl, json, pathlib, socket, struct, sys

STANDARD = [25, 465, 587, 2525, 110, 995, 143, 993, 4190]
ENGINE = [2424, 12345, 11332, 2610, 2587, 10993]
NODE_PORTS = range(30000, 32768)   # the range a Kubernetes Service of type NodePort is given a port from
API = 6443                         # the K3s node's own API port: no mail port, asked as a control


def fail(message):
    print("FAIL " + message)
    sys.exit(1)

def addresses():
    """The IPv4 addresses of this network namespace, one for each interface that has one."""
    found = {"127.0.0.1"}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            try:
                found.add(socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name[:15].encode()))[20:24]))   # SIOCGIFADDR
            except OSError:
                pass
    return sorted(found)

def connects(target, timeout=3.0):
    """[address, port, what was said first] when a TCP connection to the target stands, or None."""
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((target[0], int(target[1])))
        s.settimeout(0.5)   # a mail service greets at once; nothing is held longer than this
        try: said = s.recv(60)
        except OSError: said = b""
        return [target[0], int(target[1]), said.decode("latin1").strip()]
    except OSError:
        return None
    finally:
        s.close()

def leaves(host, port):
    """How a connection to a listener that is known to be there ends (beyond.sh). Only that there is no route to it, or no
    answer from it, shows that this network does not lead there; whatever else goes wrong shows nothing, and is said."""
    try:
        socket.create_connection((host, port), timeout=5).close()
        return "reached"
    except TimeoutError:
        return "no answer"
    except OSError as failure:
        if failure.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH): return errno.errorcode[failure.errno]
        return "inconclusive: %r" % failure

def probe():
    asked = [tuple(t) for t in json.load(sys.stdin)["targets"]]
    # The probe itself is shown to tell an open port from a closed one, here, before its findings mean anything.
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    sees_open = connects(("127.0.0.1", port)) is not None
    listener.close()
    sees_closed = connects(("127.0.0.1", port)) is None
    with concurrent.futures.ThreadPoolExecutor(max_workers=256) as pool:
        found = [f for f in pool.map(connects, asked) if f]
    json.dump({"control": sees_open and sees_closed, "asked": len(asked), "open": sorted(found), "addresses": addresses()}, sys.stdout)

def definition(path):
    lines = pathlib.Path(path).read_text().splitlines()
    while lines and lines[0].startswith("#"): lines.pop(0)
    return json.loads("\n".join(lines))

def static(paths):
    for path in paths:
        found, errors = definition(path), []
        for name, service in sorted((found.get("services") or {}).items()):
            if service.get("ports"): errors.append("the service %s publishes %s" % (name, json.dumps(service["ports"])))
            if service.get("network_mode") not in (None, "none"): errors.append("the service %s has the network mode %s" % (name, service["network_mode"]))
            if service.get("network_mode") is None and not service.get("networks"): errors.append("the service %s names no network, so it would get the default one" % name)
        for name, network in sorted((found.get("networks") or {}).items()):
            if (network or {}).get("internal") is not True: errors.append("the network %s is not internal" % name)
        if not found.get("services"): errors.append("it holds no service, so it shows nothing")
        if errors: fail("%s: %s" % (path, "; ".join(errors)))
        print("PASS %s: none of its %d services has a published port or the host's network, and its %d networks are internal"
              % (path, len(found["services"]), len(found.get("networks") or {})))

def ports_of(arguments):
    return sorted({int(a) for a in arguments if a})

def plan(mode, directory, arguments):
    directory = pathlib.Path(directory)
    own = json.loads((directory / "addresses.json").read_text())["addresses"]
    mail = set(STANDARD) | set(ENGINE)
    bound, names = set(), {}
    if mode == "baseline":
        outside, host = [], [[a, p] for a in own for p in sorted(mail)]
    elif mode == "compose":
        mail |= set(ports_of(arguments[1:]))
        declared = set()
        for container in json.loads((directory / "inspect.json").read_text()):
            name = container["Name"].lstrip("/")
            declared |= {int(p.split("/")[0]) for p in (container["Config"].get("ExposedPorts") or {})}
            for bindings in list((container["HostConfig"].get("PortBindings") or {}).values()) + list((container["NetworkSettings"].get("Ports") or {}).values()):
                bound |= {int(b["HostPort"]) for b in bindings or [] if b.get("HostPort")}
            for network in (container["NetworkSettings"].get("Networks") or {}).values():
                if network.get("IPAddress"): names[network["IPAddress"]] = name
        names.setdefault(arguments[0], "the address Mail's container takes in a live case")
        run = [[a, p] for a in sorted(names) for p in sorted(mail | declared)]
        at_host = [[a, p] for a in own for p in sorted(mail | bound)]
        outside, host = run + at_host, at_host + run
    elif mode == "k3s":
        node, declared = arguments[0], set(ports_of(arguments[1:]))
        mail |= declared
        names[node] = "the K3s node"
        at_node = [[node, p] for p in sorted(mail)]
        outside = at_node + [[node, API]]
        host = at_node + [[node, API]] + [[node, p] for p in NODE_PORTS if p not in mail] + [[a, p] for a in own for p in sorted(mail)]
    else:
        fail("unknown mode " + mode)
    (directory / "plan.json").write_text(json.dumps({"mode": mode, "names": names, "own": own, "bound": sorted(bound), "mail": sorted(mail)}))
    (directory / "ask-outside.json").write_text(json.dumps({"targets": outside}))
    (directory / "ask-host.json").write_text(json.dumps({"targets": host}))

def judge(mode, directory):
    directory = pathlib.Path(directory)
    planned = json.loads((directory / "plan.json").read_text())
    host = json.loads((directory / "host.json").read_text())
    if not host["control"]: fail("the probe in the host's network namespace cannot tell an open port from a closed one")
    if mode == "baseline":
        before = sorted({port for _, port, _ in host["open"]})
        (directory / "baseline.json").write_text(json.dumps({"ports": before, "open": host["open"]}))
        print("NOTE before anything of the run exists, %d of the host's own addresses were asked on %d mail ports: %s"
              % (len(planned["own"]), len(planned["mail"]), "none answers" if not before else
                 "the ports %s answer already (%s); nothing can be shown for them at the host's addresses, and that is said again below"
                 % (", ".join(map(str, before)), "; ".join("%s:%d %r" % tuple(o) for o in host["open"][:6]))))
        return
    outside = json.loads((directory / "outside.json").read_text())
    if not outside["control"]: fail("the probe in the container outside the run's network cannot tell an open port from a closed one")
    try: before = set(json.loads((directory / "baseline.json").read_text())["ports"])
    except FileNotFoundError: before = set()
    own, names, errors, unshown, inside = set(planned["own"]) | set(outside["addresses"]), planned["names"], [], set(), []
    for vantage, found in (("a container outside the run's network", outside), ("the host", host)):
        for address, port, said in found["open"]:
            what = "%s:%d answers %s%s" % (address, port, vantage, " and says %r" % said if said else "")
            if address in names and vantage == "the host" and mode == "compose":
                inside.append("%s:%d (%s)" % (address, port, names[address]))   # Docker's bridge: see the note below
            elif address in names and port == API and vantage == "the host":
                pass   # the control of the K3s leg: the host does reach the node, so a closed port there is closed
            elif address in names:
                errors.append("%s; that is %s" % (what, names[address]))
            elif port in before:
                unshown.add(port)
            else:
                errors.append("%s, at an address of the host, and did not before the run existed: a port is published" % what)
    if planned["bound"]:
        # Docker does not carry out a publication on an internal network, so nothing may answer; it is one all the same.
        errors.append("Docker reports that a container of the run is bound to the host ports %s" % planned["bound"])
    for error in errors: print("ERROR " + error)
    if errors: fail("%d departures: a mail port is reachable from outside the run's private network, or is published (E-20)" % len(errors))
    asked = "%d connections from a container outside the run's network and %d from the host's own network namespace" % (outside["asked"], host["asked"])
    if unshown:
        print("NOTE NOT SHOWN for the ports %s at the host's addresses: they answered before the run existed, so an answer now says nothing about the run"
              % ", ".join(map(str, sorted(unshown))))
    if mode == "compose":
        print("PASS reachability on Compose (E-20): %s; no mail port at any of the %d addresses of the run (every container it holds, and the address Mail's "
              "container takes) answers the container outside, and none answers at any of the host's %d own addresses from either, on %d ports; "
              "Docker reports no host port bound to a container of the run"
              % (asked, len(names), len(own), len(planned["mail"])))
        print("NOTE MEASURED, NOT REFUSED: from the host's own network namespace %d listeners answer at the containers' own addresses%s. A process on the host "
              "stands on the bridge of every Docker network, an internal one too; no Compose file can close that, and it is no published port (README, \"Limits to know\")"
              % (len(inside), "" if not inside else ": " + ", ".join(inside[:12]) + (" ..." if len(inside) > 12 else "")))
    else:
        node = list(names)[0]
        reached = any(address == node and port == API for address, port, _ in host["open"])
        print("PASS reachability on K3s (E-20): %s; the node at %s answers the container outside on none of %d mail ports nor on its API port, and answers the host on "
              "none of them nor on any port of the node port range %d to %d; no mail port answers at any of the host's %d own addresses%s"
              % (asked, node, len(planned["mail"]), NODE_PORTS[0], NODE_PORTS[-1], len(own),
                 " (control: the host does reach the node, on its API port)" if reached else ""))
        if not reached:
            print("NOTE the host does not reach the node at all (its API port did not answer), so the refusals from the host show only that")
        print("NOTE NOT ASKED from outside the node: the pods' and the Services' own addresses. Nothing outside the node has a route to them, and a probe for them "
              "would leave this machine by its default route. That a pod of another namespace reaches none of them is shown inside the cluster (helm.sh)")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "probe": probe()
    elif mode == "static": static(sys.argv[2:])
    elif mode == "plan": plan(sys.argv[2], sys.argv[3], sys.argv[4:])
    elif mode == "judge": judge(sys.argv[2], sys.argv[3])
    else: sys.exit(__doc__)
