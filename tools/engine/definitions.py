"""PRD 0093 E-34 and the hardening part of E-23: the Engine A deployment definitions for Compose and Helm.

The definitions under deploy/engine-a are generated from two files and nothing else: the image lock
(parity/engine-images.json, through images.py) and the recorded hardening profile (deploy/engine-a/hardening.json).
This tool

  generate   writes the Compose file and the chart into a directory. With --image-record the test-built entries get
             the digests of that run's record; without it they get a placeholder that cannot be pulled.
  check      fails unless the profile keeps to the platform profile apart from the closed set of exceptions below,
             the shipped definitions equal what the lock generates byte for byte, and they pass the hardening check.
  hardening  parses a definition (the Compose file, the output of "docker compose config --format json", the chart,
             or the output of "helm template") and fails on any departure from the profile: root or another user,
             a writable root file system, a capability, a gain of privilege, a published port, another network, a
             host path, a missing limit, an unknown key, and on Kubernetes any opening between or around the
             workloads beyond the links of the profile.

The workloads take their configuration from a mounted revision directory, /revision/current, which the agents of
order step 8 fill with what the renderer writes (src/engine/a/render). The agents do not exist yet: outside the test
harness the directory is a marked placeholder, so the programs find no configuration and do not start mail service.
Private keys are never in a revision: each workload reads the ones it needs from an operator secret mounted
read-only under /secrets (PRD 0093, Security and "Mail data and state"). Nothing here renders configuration or
starts anything.

Usage: python -I -B definitions.py generate ROOT OUT [--image-record FILE]
       python -I -B definitions.py check ROOT
       python -I -B definitions.py hardening ROOT (--compose-file FILE | --compose-json FILE | --chart DIR | --manifests FILE)
Standard library only.
"""
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import images  # noqa: E402

PROGRAMS = images.PROGRAMS
DIRECTORY = "deploy/engine-a"
PROFILE = DIRECTORY + "/hardening.json"
KEPT = ("README.md", "hardening.json")  # written by hand; everything else under DIRECTORY is generated
NAME = "mail-engine-a"
SELECTED = "engine-a"   # the Compose profile; the chart value is engine: a
NETWORK = "engine"
PART_OF = {"app.kubernetes.io/part-of": NAME}
PLACEHOLDER = ("PLACEHOLDER: /revision is filled by the agents of PRD 0093 order step 8 with what the renderer writes. The "
               "agents are not written. Until then it is empty, the program finds no configuration and no mail service starts.")
PROFILE_KEYS = {"schema", "prd", "requirement", "engine", "status", "statement", "measured", "network", "workloads"}
WORKLOAD_KEYS = {"user", "group", "volume_group", "capabilities_added", "command", "limits", "mounts", "exceptions"}
# The closed set of exceptions to the platform profile (owner decision 7). Each was measured on the pinned image
# (hardening.json, measured). Another exception needs a change here, in review, and its own measurement.
EXCEPTIONS = {
    "postfix": {"postfix-root-parent": None,
                "postfix-capabilities": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"}},
}
# The operator secrets of each workload, by the name of the mount and its path: the TLS key and certificate for the two
# programs that speak TLS, the DKIM keys for the filter that signs. A workload mounts exactly its own, read-only, and
# no other program's. The paths are the ones the renderer writes (src/engine/a/render, paths).
SECRETS = {"postfix": {"postfix-tls": "/secrets/tls"}, "dovecot": {"dovecot-tls": "/secrets/tls"}, "rspamd": {"rspamd-dkim": "/secrets/dkim"}}
SECRET_MODE = 0o440   # on Kubernetes: readable by the workload's user or volume group, by nobody else
# Postfix takes no mail while its queue volume has less free space than one and a half times the largest message it
# accepts (measured in pieces 8b and 8d). The renderer accepts a maximum message size of up to 150 MiB, so the queue
# volume must be declared with at least this much free space, in MiB.
QUEUE = ("postfix", "postfix-queue", 225)
# The closed set of links between the workloads: who opens a connection to whom, and on which TCP port. They are the
# ports the renderer writes for the three internal services (src/engine/a/render, ports). On Kubernetes nothing else
# is allowed to or from an engine pod: no name lookup, no other port, no other peer. Another link needs a change
# here, in review, together with the profile.
LINKS = (("postfix", "dovecot", 2424), ("postfix", "dovecot", 12345), ("postfix", "rspamd", 11332))
# The chart's values besides the engine selection, by the expression that reads each: one fixed cluster address for
# every workload another one connects to, and the one resolver the settings name. A workload finds another by its
# program name through a host alias for that address, never through a name lookup. No other expression is allowed
# in the chart (images.py, chart_documents), and each is allowed only where manifests() writes it.
ADDRESSES = {target: "{{ .Values.addresses.%s }}" % target for target in sorted({link[1] for link in LINKS})}
RESOLVER = "{{ .Values.resolver }}"
IPV4 = r"((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
SERVICE_KEYS = {"profiles", "image", "command", "user", "read_only", "cap_drop", "cap_add", "security_opt", "networks",
                "mem_limit", "cpus", "pids_limit", "tmpfs", "volumes", "restart"}
COMPOSE_KEYS = {"name", "services", "networks", "volumes"}
HEADER = """# GENERATED by tools/engine/definitions.py from parity/engine-images.json and deploy/engine-a/hardening.json.
# Do not edit: bash tests/engine.sh fails when this file differs from what the lock generates (PRD 0093 E-34).
# The content is JSON, which is also YAML, so that the checks read exactly what the deployment tool reads.
# Not released and not an installation instruction: the licence gate of PRD 0093 is closed.
# %s
"""


def text(value):
    return isinstance(value, str) and bool(value) and value == value.strip()


def load_profile(root):
    return images.parse_json(pathlib.Path(root, PROFILE).read_text())


def profile_errors(profile):
    """Every way the recorded profile departs from the platform profile without a known, listed exception."""
    if not isinstance(profile, dict) or set(profile) != PROFILE_KEYS or profile.get("schema") != 1:
        return ["%s: wrong schema or top-level keys" % PROFILE]
    errors = []
    if (profile["prd"], profile["requirement"], profile["engine"]) != ("0093", "E-23", "A"):
        errors.append("%s: not the PRD 0093 E-23 profile of Engine A" % PROFILE)
    network = profile["network"]
    links = network.get("links") if isinstance(network, dict) else None
    if not isinstance(network, dict) or set(network) != {"statement", "links"} or not text(network["statement"]) or not isinstance(links, list):
        errors.append("%s: network holds a statement and the links between the workloads" % PROFILE)
    elif not all(isinstance(l, dict) and set(l) == {"from", "to", "port", "what"} and text(l["what"])
                 and isinstance(l["port"], int) and not isinstance(l["port"], bool) for l in links):
        errors.append("%s: a link holds from, to, a port and what it carries" % PROFILE)
    elif [(l["from"], l["to"], l["port"]) for l in links] != list(LINKS):
        errors.append("%s: the links between the workloads are not exactly %s; this check knows no other opening"
                      % (PROFILE, ", ".join("%s to %s on %d" % link for link in LINKS)))
    if errors:
        return errors
    workloads = profile["workloads"]
    if not isinstance(workloads, dict) or set(workloads) != set(PROGRAMS):
        return errors + ["%s: the workloads must be exactly %s" % (PROFILE, ", ".join(PROGRAMS))]
    for program in PROGRAMS:
        workload, known = workloads[program], EXCEPTIONS.get(program, {})

        def error(message):
            errors.append("%s: %s" % (program, message))
        if not isinstance(workload, dict) or set(workload) != WORKLOAD_KEYS:
            error("a workload holds exactly %s" % ", ".join(sorted(WORKLOAD_KEYS)))
            continue
        listed = []
        for exception in workload["exceptions"] if isinstance(workload["exceptions"], list) else [None]:
            if (not isinstance(exception, dict) or set(exception) != {"id", "what", "why"}
                    or not all(text(v) for v in exception.values())):
                error("an exception holds an id, what it is and why it is needed")
            elif exception["id"] not in known or exception["id"] in listed:
                error("the exception %s is not one this check knows for %s, or is listed twice" % (exception["id"], program))
            else:
                listed.append(exception["id"])
        ids = [workload[k] for k in ("user", "group", "volume_group")]
        if not all(isinstance(i, int) and not isinstance(i, bool) and 0 <= i < 65536 for i in ids):
            error("user, group and volume_group are numeric ids")
            continue
        root = workload["user"] == 0 or workload["group"] == 0
        if root != (program + "-root-parent" in listed):
            error("runs as root without a listed exception" if root else "lists a root exception it does not use")
        if workload["volume_group"] == 0:
            error("the volume group is root")
        capabilities = workload["capabilities_added"]
        if (not isinstance(capabilities, list) or not all(text(c) for c in capabilities)
                or capabilities != sorted(set(capabilities))):
            error("capabilities_added is a sorted list of capability names")
            continue
        if bool(capabilities) != (program + "-capabilities" in listed):
            error("adds a capability without a listed exception" if capabilities else "lists a capability exception it does not use")
        elif capabilities and not set(capabilities) <= known[program + "-capabilities"]:
            error("adds %s, which the measured exception does not cover" % ", ".join(sorted(set(capabilities) - known[program + "-capabilities"])))
        command = workload["command"]
        if (not isinstance(command, list) or not command or not all(text(c) for c in command)
                or not any(c.startswith("/revision/current/") for c in command)):
            error("the command must take the configuration from /revision/current/")
        limits = workload["limits"]
        if (not isinstance(limits, dict) or set(limits) != {"cpu_millis", "memory_mib", "pids"}
                or not all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in limits.values())):
            error("limits holds a positive cpu_millis, memory_mib and pids")
        mounts, paths, revisions, secrets, free = workload["mounts"], [], 0, {}, {}
        for mount in mounts if isinstance(mounts, list) and mounts else [None]:
            kind = mount.get("kind") if isinstance(mount, dict) else None
            path = mount.get("path") if isinstance(mount, dict) else None
            if not (text(path) and re.match(r"(/[a-z0-9._-]+)+\Z", path)) or path in paths or path.split("/")[1] in ("etc", "proc", "sys", "dev", "boot"):
                error("a mount needs its own absolute path outside the system directories, not %r" % (path,))
                continue
            paths.append(path)
            if kind == "scratch":
                good = (set(mount) == {"kind", "path", "size_mib", "mode", "uid", "gid"} and isinstance(mount["size_mib"], int)
                        and 0 < mount["size_mib"] <= 256 and isinstance(mount["mode"], str) and re.match(r"[01][0-7]{3}\Z", mount["mode"])
                        and all(isinstance(mount[k], int) and not isinstance(mount[k], bool) for k in ("uid", "gid")))
            elif kind in ("volume", "revision", "secret"):
                keys = {"kind", "name", "path", "read_only", "holds"} | ({"min_free_mib"} if kind == "volume" and "min_free_mib" in mount else set())
                good = (set(mount) == keys and text(mount["holds"])
                        and isinstance(mount["name"], str) and re.match(r"%s-[a-z]+\Z" % program, mount["name"])
                        and isinstance(mount["read_only"], bool))
                if good and "min_free_mib" in mount:
                    free[mount["name"]] = mount["min_free_mib"]
                    good = isinstance(mount["min_free_mib"], int) and not isinstance(mount["min_free_mib"], bool) and 0 < mount["min_free_mib"] <= 1048576
                if good and kind == "secret":
                    secrets[mount["name"]] = mount["path"]
                    good = mount["read_only"] is True
                if good and kind == "revision":
                    revisions += 1
                    good = (mount["name"], mount["path"], mount["read_only"]) == (program + "-revision", "/revision", True) \
                        and mount["holds"].startswith("PLACEHOLDER")
            else:
                good = False
            if not good:
                error("the mount at %s is malformed" % path)
        if revisions != 1 or "/tmp" not in paths:
            error("a workload mounts exactly one read-only revision directory at /revision, and a scratch /tmp")
        if secrets != SECRETS[program]:
            error("mounts the operator secrets %s, read-only; a workload mounts exactly %s and no other program's keys"
                  % (secrets or "none", ", ".join("%s at %s" % item for item in sorted(SECRETS[program].items()))))
        if any(path == "/secrets" or path.startswith("/secrets/") for path in paths if path not in secrets.values()):
            error("mounts something under /secrets that is not an operator secret")
        if program == QUEUE[0] and not (isinstance(free.get(QUEUE[1]), int) and free[QUEUE[1]] >= QUEUE[2]):
            error("the volume %s must declare min_free_mib of at least %d: Postfix takes no mail with less free space "
                  "than one and a half times the largest message size" % (QUEUE[1], QUEUE[2]))
        elif [name for name in free if (program, name) != QUEUE[:2]]:
            error("only %s declares min_free_mib" % QUEUE[1])
    return errors


def scratch_name(path):
    return "scratch-" + path.strip("/").replace("/", "-").replace(".", "-")


def tmpfs(mount):
    return "%s:size=%dm,mode=%s,uid=%d,gid=%d" % (mount["path"], mount["size_mib"], mount["mode"], mount["uid"], mount["gid"])


def compose_service(workload, image):
    service = {
        "profiles": [SELECTED],
        "image": image,
        "command": workload["command"],
        "user": "%d:%d" % (workload["user"], workload["group"]),
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "networks": [NETWORK],
        "mem_limit": "%dm" % workload["limits"]["memory_mib"],
        "cpus": workload["limits"]["cpu_millis"] / 1000,
        "pids_limit": workload["limits"]["pids"],
        "tmpfs": [tmpfs(m) for m in workload["mounts"] if m["kind"] == "scratch"],
        "volumes": [{"type": "volume", "source": m["name"], "target": m["path"], "read_only": m["read_only"]}
                    for m in workload["mounts"] if m["kind"] != "scratch"],
        "restart": "unless-stopped",
    }
    if workload["capabilities_added"]:
        service["cap_add"] = workload["capabilities_added"]
    return service


def compose(profile, references):
    workloads = profile["workloads"]
    return {
        "name": NAME,
        "services": {p: compose_service(workloads[p], references[p]) for p in PROGRAMS},
        "networks": {NETWORK: {"internal": True}},
        "volumes": {m["name"]: {} for p in PROGRAMS for m in workloads[p]["mounts"] if m["kind"] != "scratch"},
    }


def manifests(profile, references):
    links = [(link["from"], link["to"], link["port"]) for link in profile["network"]["links"]]

    def selector_of(program):
        return {"app.kubernetes.io/name": "%s-%s" % (NAME, program)}

    def rules(direction, program):
        """One rule for each workload on the other end of a link of this one, with exactly the ports of those links."""
        mine, theirs = (1, 0) if direction == "from" else (0, 1)
        return [{direction: [{"podSelector": {"matchLabels": selector_of(other)}}],
                 "ports": [{"protocol": "TCP", "port": link[2]} for link in links if link[mine] == program and link[theirs] == other]}
                for other in PROGRAMS if any(link[mine] == program and link[theirs] == other for link in links)]
    # First: every pod of the engine is closed in both directions. A policy can only add to another, so each of the
    # three that follow opens exactly the links of its workload and nothing else exists to open more.
    docs = [{
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": NAME, "labels": dict(PART_OF)},
        "spec": {"podSelector": {"matchLabels": dict(PART_OF)}, "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": []},
    }]
    for program in PROGRAMS:
        docs.append({
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "%s-%s" % (NAME, program), "labels": dict(PART_OF, **selector_of(program))},
            "spec": {"podSelector": {"matchLabels": selector_of(program)}, "policyTypes": ["Ingress", "Egress"],
                     "ingress": rules("from", program), "egress": rules("to", program)},
        })
    for program in PROGRAMS:
        workload, name = profile["workloads"][program], "%s-%s" % (NAME, program)
        selector = selector_of(program)
        labels = dict(PART_OF, **selector)
        listens = [link[2] for link in links if link[1] == program]
        aliases = [{"ip": ADDRESSES[target], "hostnames": [target]} for target in sorted({link[1] for link in links if link[0] == program})]
        limits = {"cpu": "%dm" % workload["limits"]["cpu_millis"], "memory": "%dMi" % workload["limits"]["memory_mib"]}
        capabilities = {"drop": ["ALL"]}
        if workload["capabilities_added"]:
            capabilities["add"] = workload["capabilities_added"]
        mounts, volumes = [], []
        for mount in workload["mounts"]:
            if mount["kind"] == "scratch":
                volume = scratch_name(mount["path"])
                volumes.append({"name": volume, "emptyDir": {"medium": "Memory", "sizeLimit": "%dMi" % mount["size_mib"]}})
                mounts.append({"name": volume, "mountPath": mount["path"], "readOnly": False})
            elif mount["kind"] == "secret":
                # An operator secret is a Secret the operator creates, never a value of the chart and never a claim.
                volumes.append({"name": mount["name"], "secret": {"secretName": "%s-%s" % (NAME, mount["name"]), "defaultMode": SECRET_MODE}})
                mounts.append({"name": mount["name"], "mountPath": mount["path"], "readOnly": True})
            else:
                volumes.append({"name": mount["name"], "persistentVolumeClaim": {
                    "claimName": "%s-%s" % (NAME, mount["name"]), "readOnly": mount["read_only"]}})
                mounts.append({"name": mount["name"], "mountPath": mount["path"], "readOnly": mount["read_only"]})
        # A workload another one connects to has one fixed cluster-internal address with exactly the ports of its
        # links. A workload nothing connects to keeps a headless Service without a port. Nothing is published.
        service = {"type": "ClusterIP", "clusterIP": ADDRESSES[program], "selector": selector,
                   "ports": [{"name": "tcp-%d" % port, "protocol": "TCP", "port": port, "targetPort": port} for port in listens]} \
            if listens else {"clusterIP": "None", "selector": selector}
        docs.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "labels": labels}, "spec": service})
        # Name lookup: the pod asks only the resolver the operator names, the one the settings give the renderer, and
        # never the cluster's; the policy above lets no query out. The other workloads are host aliases.
        lookup = {"dnsPolicy": "None", "dnsConfig": {"nameservers": [RESOLVER]}}
        if aliases:
            lookup["hostAliases"] = aliases
        docs.append({
            "apiVersion": "apps/v1", "kind": "StatefulSet",
            "metadata": {"name": name, "labels": labels, "annotations": {"fuzzypeanut.org/engine-a-configuration": PLACEHOLDER}},
            "spec": {"replicas": 1, "serviceName": name, "selector": {"matchLabels": selector}, "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "automountServiceAccountToken": False,
                    "enableServiceLinks": False,
                    **lookup,
                    "securityContext": {"runAsUser": workload["user"], "runAsGroup": workload["group"],
                                        "runAsNonRoot": workload["user"] != 0, "fsGroup": workload["volume_group"],
                                        "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": program, "image": references[program], "command": workload["command"],
                        "securityContext": {"allowPrivilegeEscalation": False, "privileged": False,
                                            "readOnlyRootFilesystem": True, "capabilities": capabilities},
                        "resources": {"limits": limits, "requests": dict(limits)},
                        "volumeMounts": mounts}],
                    "volumes": volumes}}},
        })
    return docs


def dump(value):
    return json.dumps(value, indent=1) + "\n"


def generate(data, profile, record=None):
    """The generated files, by their path under deploy/engine-a."""
    references = images.references(data["lock"], record)
    chart = "\n---\n".join(dump(doc).rstrip("\n") for doc in manifests(profile, references))
    return {
        "compose.yaml": HEADER % ("Off by default: every service is in the profile %s, so no command starts one without --profile %s.\n# %s"
                                  % (SELECTED, SELECTED, PLACEHOLDER)) + dump(compose(profile, references)),
        "chart/Chart.yaml": HEADER % "The engine is a deployment of its own, apart from the Mail plugin (PRD 0093, Deployment)."
        + dump({"apiVersion": "v2", "name": NAME, "type": "application", "version": "0.0.0", "appVersion": "unreleased",
                "description": "Mail hosting Engine A (PRD 0093): Postfix, Dovecot CE and Rspamd. Not released."}),
        "chart/values.yaml": HEADER % ("Off by default: with engine none the chart renders nothing. The only other value is a.\n"
                                       "# With engine a the operator must give: addresses, one free address of the cluster's Service range for each\n"
                                       "# workload another one connects to (the workloads find each other by these, without any name lookup), and\n"
                                       "# resolver, the address of the one resolver the Mail settings name. Each is one IPv4 address.\n"
                                       "# There is no value for an image, a tag, a digest, a port, a volume, a limit, a host name or a policy.")
        + dump({"engine": "none", "addresses": {target: "" for target in ADDRESSES}, "resolver": ""}),
        "chart/values.schema.json": dump(values_schema()),
        # The gate comes first, so that with no engine selected the chart renders nothing at all, not even a comment.
        "chart/" + images.CHART_TEMPLATE: images.GATE + "\n" + HEADER % PLACEHOLDER + chart + "\n" + images.GATE_END + "\n",
    }


def values_schema():
    """The chart's values: the engine selection, and with engine a one IPv4 address for each of the closed set above."""
    address = {"type": "string", "pattern": "^(%s)?$" % IPV4}
    given = {"type": "string", "pattern": "^%s$" % IPV4}
    return {
        "$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "additionalProperties": False,
        "required": ["engine", "addresses", "resolver"],
        "properties": {"engine": {"enum": ["none", "a"]},
                       "addresses": {"type": "object", "additionalProperties": False, "required": sorted(ADDRESSES),
                                     "properties": {target: dict(address) for target in sorted(ADDRESSES)}},
                       "resolver": dict(address)},
        "if": {"properties": {"engine": {"const": "a"}}},
        "then": {"properties": {"addresses": {"properties": {target: dict(given) for target in sorted(ADDRESSES)}}, "resolver": dict(given)}},
    }


def shipped_errors(root, generated):
    directory = pathlib.Path(root, DIRECTORY)
    shipped = {str(p.relative_to(directory)): p.read_text() for p in directory.rglob("*") if p.is_file()}
    errors = []
    for path in sorted(set(shipped) | set(generated)):
        if path in KEPT and path in shipped:
            continue
        if path not in generated:
            errors.append("%s/%s is not a generated file" % (DIRECTORY, path))
        elif shipped.get(path) != generated[path]:
            errors.append("%s/%s %s what %s and %s generate" % (DIRECTORY, path, "differs from" if path in shipped else "is missing from", images.LOCK, PROFILE))
    return errors


def megabytes(value):
    """A Compose memory size in MiB: 256m as written, or the bytes that docker compose config prints."""
    if isinstance(value, str) and re.match(r"[0-9]+m\Z", value):
        return int(value[:-1])
    if isinstance(value, (int, str)) and not isinstance(value, bool) and re.match(r"[0-9]+\Z", str(value)) and int(value) % 1048576 == 0:
        return int(value) // 1048576
    return None


def compose_errors(document, profile):
    """Every departure of a Compose definition, as written or as docker compose config prints it, from the profile."""
    errors = profile_errors(profile)
    if errors:
        return ["the profile itself fails: " + e for e in errors]
    if not isinstance(document, dict) or not set(document) <= COMPOSE_KEYS or document.get("name") != NAME:
        return ["the Compose definition holds something other than name (%s), services, networks and volumes" % NAME]
    services, wanted = document.get("services"), compose(profile, {p: None for p in PROGRAMS})
    if not isinstance(services, dict) or set(services) != set(PROGRAMS):
        return ["the Compose services must be exactly %s" % ", ".join(PROGRAMS)]
    network = (document.get("networks") or {}).get(NETWORK)
    if (set(document.get("networks") or {}) != {NETWORK} or not isinstance(network, dict) or network.get("internal") is not True
            or not set(network) <= {"internal", "name", "ipam"} or network.get("ipam") not in (None, {})):
        errors.append("the only network must be %s, internal, with nothing else set" % NETWORK)
    volumes = document.get("volumes") or {}
    if set(volumes) != set(wanted["volumes"]) or not all(isinstance(v, dict) and set(v) <= {"name"} for v in volumes.values()):
        errors.append("the volumes must be exactly %s, each a plain named volume" % ", ".join(sorted(wanted["volumes"])))
    for program in PROGRAMS:
        service, want = services[program], wanted["services"][program]

        def error(message):
            errors.append("Compose service %s: %s" % (program, message))
        if not isinstance(service, dict):
            error("malformed")
            continue
        extra = sorted(k for k in service if k not in SERVICE_KEYS and not (k == "entrypoint" and service[k] is None))
        if extra:
            error("holds %s, which the profile does not allow (a published port, a build, a device, a host namespace "
                  "and every other key are refused)" % ", ".join(extra))
        if service.get("profiles") != [SELECTED]:
            error("is not in the profile %s alone, so it could start with no engine selected" % SELECTED)
        if service.get("user") != want["user"]:
            error("runs as user %r, the profile says %s" % (service.get("user"), want["user"]))
        if service.get("read_only") is not True:
            error("the root file system is not read-only")
        if service.get("cap_drop") != ["ALL"]:
            error("does not drop every capability")
        if sorted(service.get("cap_add") or []) != want.get("cap_add", []):
            error("adds the capabilities %s, the profile allows %s" % (sorted(service.get("cap_add") or []), want.get("cap_add", [])))
        if service.get("security_opt") != ["no-new-privileges:true"]:
            error("security_opt is not exactly no-new-privileges:true")
        networks = service.get("networks")
        if (sorted(networks) if isinstance(networks, (list, dict)) else None) != [NETWORK] or (isinstance(networks, dict) and networks[NETWORK] is not None):
            error("is on a network other than %s alone" % NETWORK)
        if megabytes(service.get("mem_limit")) != megabytes(want["mem_limit"]) or service.get("cpus") != want["cpus"] \
                or service.get("pids_limit") != want["pids_limit"]:
            error("the limits are memory %r, cpus %r, pids %r, the profile says %s, %s, %s"
                  % (service.get("mem_limit"), service.get("cpus"), service.get("pids_limit"), want["mem_limit"], want["cpus"], want["pids_limit"]))
        if service.get("command") != want["command"]:
            error("the command is not the one in the profile")
        if service.get("tmpfs") != want["tmpfs"]:
            error("the memory file systems are not those in the profile")
        mounts = service.get("volumes")
        found = [(m.get("type"), m.get("source"), m.get("target"), bool(m.get("read_only", False)))
                 if isinstance(m, dict) and set(m) <= {"type", "source", "target", "read_only", "volume"} and m.get("volume") in (None, {})
                 else None for m in mounts] if isinstance(mounts, list) else [None]
        if found != [(m["type"], m["source"], m["target"], m["read_only"]) for m in want["volumes"]]:
            error("the mounts are not exactly the named volumes in the profile (a host path is refused)")
        if service.get("restart") != want["restart"]:
            error("restart is not %s" % want["restart"])
    return errors


def static_errors(value):
    """A written definition has no variable: nothing outside the file can change it."""
    if isinstance(value, dict):
        return [e for k, v in value.items() for e in static_errors(k) + static_errors(v)]
    if isinstance(value, list):
        return [e for v in value for e in static_errors(v)]
    return ["the Compose file holds %r: a variable could change the definition from outside" % value] \
        if isinstance(value, str) and "$" in value else []


def keys_error(value, allowed, where):
    extra = sorted(set(value) - set(allowed)) if isinstance(value, dict) else ["a malformed value"]
    return ["%s: holds %s, which the profile does not allow" % (where, ", ".join(extra))] if extra else []


def manifest_errors(docs, profile):
    """Every departure of the Kubernetes manifests, as written or as helm template prints them, from the profile."""
    errors = profile_errors(profile)
    if errors:
        return ["the profile itself fails: " + e for e in errors]
    wanted = {(d["kind"], d["metadata"]["name"]): d for d in manifests(profile, {p: None for p in PROGRAMS})}
    docs, found = given_values(docs, errors), {}
    for doc in docs:
        key = (doc.get("kind"), (doc.get("metadata") or {}).get("name") if isinstance(doc.get("metadata"), dict) else None)
        if key not in wanted or key in found:
            errors.append("%s %s is not one of the engine's objects, or is given twice (an Ingress, a published Service, "
                          "a host path volume and every other kind are refused)" % key)
        else:
            found[key] = doc
    for key in wanted:
        if key not in found:
            errors.append("%s %s is missing" % key)
    for key, doc in sorted(found.items()):
        want, where = wanted[key], "%s %s" % key
        errors += keys_error(doc, want, where) + keys_error(doc["metadata"], want["metadata"], where + " metadata")
        if doc.get("apiVersion") != want["apiVersion"] or doc["metadata"].get("labels") != want["metadata"]["labels"]:
            errors.append("%s: the apiVersion or the labels are not the generated ones" % where)
        spec = doc.get("spec")
        if not isinstance(spec, dict):
            errors.append("%s: no spec" % where)
        elif key[0] == "NetworkPolicy":
            if spec != want["spec"]:
                errors.append("%s: is not the generated policy: all traffic to and from the engine's pods is denied except the "
                              "links of the profile, each on its one port (name lookup, an address block, a namespace, "
                              "another port and another peer are refused)" % where)
        elif key[0] == "Service":
            if spec != want["spec"]:
                errors.append("%s: is not the generated cluster-internal Service: headless without a port, or one fixed "
                              "cluster address with exactly the ports of the profile's links (a node port, a load balancer, "
                              "an external address and another port are refused)" % where)
        else:
            errors += statefulset_errors(spec, want["spec"], where)
    return errors


def given_values(docs, errors):
    """The documents with every address a chart value gave put back as the expression that reads it, so that they can
    be compared with what the generator writes. A written chart holds the expressions and is returned as it is. What
    helm template prints holds addresses: each must be one IPv4 address, the same wherever its value is read, and the
    workloads' addresses must differ. Anything else stays as it is and fails the comparison."""
    docs = json.loads(json.dumps(docs))
    if "{{" in json.dumps(docs):
        return docs
    given, resolvers = {}, set()
    for doc in docs:
        spec = doc.get("spec") if isinstance(doc, dict) else None
        for target in ADDRESSES:
            if (isinstance(spec, dict) and doc.get("kind") == "Service" and isinstance(doc.get("metadata"), dict)
                    and doc["metadata"].get("name") == "%s-%s" % (NAME, target)):
                address = spec.get("clusterIP")
                if isinstance(address, str) and re.fullmatch(IPV4, address) and target not in given:
                    given[target], spec["clusterIP"] = address, ADDRESSES[target]
    if len(set(given.values())) != len(given):
        errors.append("the workloads' addresses %s are not different addresses" % ", ".join(sorted(given.values())))
    for doc in docs:
        template = doc["spec"].get("template") if isinstance(doc, dict) and doc.get("kind") == "StatefulSet" and isinstance(doc.get("spec"), dict) else None
        pod = template.get("spec") if isinstance(template, dict) else None
        if not isinstance(pod, dict):
            continue
        for alias in pod["hostAliases"] if isinstance(pod.get("hostAliases"), list) else []:
            names = alias.get("hostnames") if isinstance(alias, dict) else None
            if isinstance(names, list) and len(names) == 1 and isinstance(names[0], str) and names[0] in given and alias.get("ip") == given[names[0]]:
                alias["ip"] = ADDRESSES[names[0]]
        servers = pod["dnsConfig"].get("nameservers") if isinstance(pod.get("dnsConfig"), dict) else None
        if isinstance(servers, list) and len(servers) == 1 and isinstance(servers[0], str) and re.fullmatch(IPV4, servers[0]):
            resolvers.add(servers[0])
            servers[0] = RESOLVER
    if len(resolvers) > 1:
        errors.append("the pods ask different resolvers: %s" % ", ".join(sorted(resolvers)))
    return docs


def statefulset_errors(spec, want, where):
    errors = keys_error(spec, want, where + " spec")
    if any(spec.get(k) != want[k] for k in ("replicas", "serviceName", "selector")):
        errors.append("%s: replicas, serviceName or selector are not the generated ones" % where)
    template = spec.get("template")
    pod = template.get("spec") if isinstance(template, dict) else None
    if not isinstance(pod, dict) or template.get("metadata") != want["template"]["metadata"] or set(template) != {"metadata", "spec"}:
        return errors + ["%s: the pod template is malformed or carries other labels" % where]
    wanted = want["template"]["spec"]
    errors += keys_error(pod, wanted, where + " pod")
    if pod.get("automountServiceAccountToken") is not False or pod.get("enableServiceLinks") is not False:
        errors.append("%s: the pod mounts a service account token or service links" % where)
    if any(pod.get(k) != wanted.get(k) for k in ("dnsPolicy", "dnsConfig", "hostAliases")):
        errors.append("%s: the name lookup is not the generated one: the pod asks only the one resolver the operator names, "
                      "and knows the workloads it connects to by a host alias for the address of each one's Service (the "
                      "cluster's resolver, a search list, another alias and another address are refused)" % where)
    context, wanted_context = pod.get("securityContext"), wanted["securityContext"]
    if not isinstance(context, dict):
        return errors + ["%s: the pod has no securityContext" % where]
    errors += keys_error(context, wanted_context, where + " pod securityContext")
    if any(context.get(k) != wanted_context[k] for k in ("runAsUser", "runAsGroup", "fsGroup")):
        errors.append("%s: runs as user %r, group %r, volume group %r, the profile says %s, %s, %s" % (
            where, context.get("runAsUser"), context.get("runAsGroup"), context.get("fsGroup"),
            wanted_context["runAsUser"], wanted_context["runAsGroup"], wanted_context["fsGroup"]))
    if context.get("runAsNonRoot") is not wanted_context["runAsNonRoot"]:
        errors.append("%s: runAsNonRoot is %r, the profile says %s" % (where, context.get("runAsNonRoot"), wanted_context["runAsNonRoot"]))
    if context.get("seccompProfile") != {"type": "RuntimeDefault"}:
        errors.append("%s: the seccomp profile is not RuntimeDefault" % where)
    containers = pod.get("containers")
    if not isinstance(containers, list) or len(containers) != 1 or not isinstance(containers[0], dict):
        return errors + ["%s: the pod must hold exactly one container" % where]
    container, wanted_container = containers[0], wanted["containers"][0]
    errors += keys_error(container, wanted_container, where + " container")
    security, wanted_security = container.get("securityContext"), wanted_container["securityContext"]
    if not isinstance(security, dict):
        return errors + ["%s: the container has no securityContext" % where]
    errors += keys_error(security, wanted_security, where + " container securityContext")
    if security.get("readOnlyRootFilesystem") is not True:
        errors.append("%s: the root file system is not read-only" % where)
    if security.get("allowPrivilegeEscalation") is not False or security.get("privileged") is not False:
        errors.append("%s: the container may gain privilege or is privileged" % where)
    capabilities = security.get("capabilities")
    if not isinstance(capabilities, dict) or capabilities.get("drop") != ["ALL"] or set(capabilities) - {"drop", "add"}:
        errors.append("%s: does not drop every capability" % where)
    elif sorted(capabilities.get("add") or []) != wanted_security["capabilities"].get("add", []):
        errors.append("%s: adds the capabilities %s, the profile allows %s" % (
            where, sorted(capabilities.get("add") or []), wanted_security["capabilities"].get("add", [])))
    if container.get("resources") != wanted_container["resources"]:
        errors.append("%s: the limits and requests are %r, the profile says %r" % (where, container.get("resources"), wanted_container["resources"]))
    if container.get("name") != wanted_container["name"] or container.get("command") != wanted_container["command"]:
        errors.append("%s: the container name or command is not the one in the profile" % where)
    if container.get("volumeMounts") != wanted_container["volumeMounts"] or pod.get("volumes") != wanted["volumes"]:
        errors.append("%s: the volumes and mounts are not exactly the claims, operator secrets and memory file systems in the "
                      "profile (a host path, another secret, a projected or another volume is refused)" % where)
    return errors


def hardening(root, form, path):
    profile = load_profile(root)
    if form == "--compose-file":
        document = images.documents(images.read(path), "the Compose file")
        return (compose_errors(document[0], profile) + static_errors(document[0])) if len(document) == 1 else ["the Compose file holds several documents"]
    if form == "--compose-json":
        return compose_errors(images.parse_json(images.read(path)), profile)
    if form == "--chart":
        return manifest_errors(images.chart_documents(path), profile)
    if form == "--manifests":
        return manifest_errors(images.documents(images.read(path), "the rendered manifests"), profile)
    raise ValueError("unknown form %s" % form)


def report(errors, failure, success):
    for error in errors:
        print("ERROR " + error)
    print(("FAIL %d %s" % (len(errors), failure)) if errors else "PASS " + success)
    return 1 if errors else 0


def main(argv):
    usage = "Usage:" + __doc__.split("Usage:")[1].rstrip()
    if len(argv) < 3 or argv[1] not in ("generate", "check", "hardening"):
        print(usage)
        return 2
    command, root, rest = argv[1], argv[2], argv[3:]
    data, profile = images.load(root), load_profile(root)
    errors = ["the lock: " + e for e in images.verify(data)] + ["the profile: " + e for e in profile_errors(profile)]
    if command == "generate" and len(rest) in (1, 3) and (len(rest) == 1 or rest[1] == "--image-record"):
        record = images.parse_json(images.read(rest[2])) if len(rest) == 3 else None
        if record is not None and not errors:
            errors = images.record_errors(data, record)
        if errors:
            return report(errors, "errors: nothing is generated", "")
        for path, content in generate(data, profile, record).items():
            target = pathlib.Path(rest[0], path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        print("Wrote %s" % ", ".join(sorted(generate(data, profile, record))))
        return 0
    if command == "check" and not rest:
        if not errors:
            errors = shipped_errors(root, generate(data, profile))
        if not errors:
            directory = pathlib.Path(root, DIRECTORY)
            errors = hardening(root, "--compose-file", directory / "compose.yaml") + hardening(root, "--chart", directory / "chart")
            wanted = sorted(images.references(data["lock"]).values())
            for form, path in (("--compose-file", directory / "compose.yaml"), ("--chart", directory / "chart")):
                if sorted(reference for _, reference in images.found_images(form, path)) != wanted:
                    errors.append("%s holds an image reference that %s does not give" % (path, images.LOCK))
        for program in PROGRAMS:
            workload = profile["workloads"][program]
            print("PROFILE %s user %d:%d, read-only root, capabilities dropped ALL and added %s, limits %s, exceptions %s" % (
                program, workload["user"], workload["group"], ",".join(workload["capabilities_added"]) or "none",
                json.dumps(workload["limits"], sort_keys=True), ",".join(e["id"] for e in workload["exceptions"]) or "none"))
        return report(errors, "differences: %s is not what %s and %s generate, or departs from the profile" % (DIRECTORY, images.LOCK, PROFILE),
                      "%s equals what %s and %s generate, and keeps to the hardening profile with its listed exceptions "
                      "(PRD 0093 E-34; the hardening part of E-23)" % (DIRECTORY, images.LOCK, PROFILE))
    if command == "hardening" and len(rest) == 2:
        try:
            errors = errors or hardening(root, rest[0], rest[1])
        except ValueError as failure:
            errors = [str(failure)]
        return report(errors, "departures from the hardening profile (PRD 0093 E-23)",
                      "the definition keeps to the hardening profile with its listed exceptions (PRD 0093 E-23)")
    print(usage)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
