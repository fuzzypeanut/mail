"""Negative and positive cases for definitions.py (PRD 0093 E-34 and the hardening part of E-23). Each negative case
changes a copy of what the committed lock and profile generate, or a copy of the committed files. Nothing is started.
Run: python -I -B tools/engine/test_definitions.py."""
import contextlib
import copy
import io
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import definitions  # noqa: E402
import images  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
DATA = images.load(ROOT)
PROFILE = definitions.load_profile(ROOT)
REFERENCES = images.references(DATA["lock"])
OTHER = "sha256:" + "a" * 64


def quiet(main, argv):
    with contextlib.redirect_stdout(io.StringIO()):
        return main(argv)


class Case(unittest.TestCase):
    def assert_error(self, errors, fragment):
        self.assertTrue(any(fragment in e for e in errors), "expected an error containing %r, got %r" % (fragment, errors))


class Profile(Case):
    def changed(self, program, **changes):
        profile = copy.deepcopy(PROFILE)
        profile["workloads"][program].update(changes)
        return definitions.profile_errors(profile)

    def test_committed_profile_keeps_to_the_platform_profile_with_listed_exceptions(self):
        self.assertEqual(definitions.profile_errors(PROFILE), [])
        self.assertEqual([p for p in definitions.PROGRAMS if PROFILE["workloads"][p]["exceptions"]], ["postfix"])
        self.assertEqual([p for p in definitions.PROGRAMS if PROFILE["workloads"][p]["user"] == 0], ["postfix"])

    def test_root_without_a_known_exception_fails(self):
        self.assert_error(self.changed("dovecot", user=0), "dovecot: runs as root without a listed exception")
        self.assert_error(self.changed("rspamd", group=0), "rspamd: runs as root without a listed exception")
        exception = [{"id": "dovecot-root-parent", "what": "x", "why": "x"}]
        self.assert_error(self.changed("dovecot", user=0, exceptions=exception), "is not one this check knows for dovecot")
        self.assert_error(self.changed("postfix", exceptions=[]), "postfix: runs as root without a listed exception")

    def test_capability_without_a_known_exception_fails(self):
        self.assert_error(self.changed("rspamd", capabilities_added=["NET_BIND_SERVICE"]), "rspamd: adds a capability without a listed exception")
        more = sorted(PROFILE["workloads"]["postfix"]["capabilities_added"] + ["NET_ADMIN"])
        self.assert_error(self.changed("postfix", capabilities_added=more), "postfix: adds NET_ADMIN, which the measured exception does not cover")
        more = sorted(PROFILE["workloads"]["postfix"]["capabilities_added"] + ["SYS_ADMIN"])
        self.assert_error(self.changed("postfix", capabilities_added=more), "postfix: adds SYS_ADMIN")

    def test_exception_that_is_listed_and_not_used_fails(self):
        self.assert_error(self.changed("postfix", user=995, group=995), "postfix: lists a root exception it does not use")
        self.assert_error(self.changed("postfix", capabilities_added=[]), "postfix: lists a capability exception it does not use")

    def test_configuration_from_anywhere_but_the_revision_directory_fails(self):
        self.assert_error(self.changed("rspamd", command=["/usr/bin/rspamd", "-f"]), "must take the configuration from /revision/current/")
        mounts = [m for m in PROFILE["workloads"]["rspamd"]["mounts"] if m["kind"] != "revision"]
        self.assert_error(self.changed("rspamd", mounts=mounts), "exactly one read-only revision directory")
        mounts = copy.deepcopy(PROFILE["workloads"]["rspamd"]["mounts"])
        mounts[0]["read_only"] = False
        self.assert_error(self.changed("rspamd", mounts=mounts), "the mount at /revision is malformed")

    def test_missing_limit_or_system_mount_fails(self):
        self.assert_error(self.changed("dovecot", limits={"cpu_millis": 1000, "memory_mib": 512}), "limits holds a positive")
        self.assert_error(self.changed("dovecot", limits={"cpu_millis": 1000, "memory_mib": 0, "pids": 1}), "limits holds a positive")
        mounts = copy.deepcopy(PROFILE["workloads"]["dovecot"]["mounts"])
        mounts[0]["path"] = "/etc/dovecot"
        self.assert_error(self.changed("dovecot", mounts=mounts), "outside the system directories")

    def test_keys_come_only_from_the_workloads_own_read_only_operator_secret(self):
        def mounts(program, change):
            found = copy.deepcopy(PROFILE["workloads"][program]["mounts"])
            change(found, next(i for i, m in enumerate(found) if m["kind"] == "secret"))
            return self.changed(program, mounts=found)
        for program, name, path in (("postfix", "postfix-tls", "/secrets/tls"), ("dovecot", "dovecot-tls", "/secrets/tls"), ("rspamd", "rspamd-dkim", "/secrets/dkim")):
            secret = [m for m in PROFILE["workloads"][program]["mounts"] if m["kind"] == "secret"]
            self.assertEqual([(m["name"], m["path"], m["read_only"]) for m in secret], [(name, path, True)])
            self.assert_error(mounts(program, lambda found, at: found.pop(at)), "%s: mounts the operator secrets none" % program)
            self.assert_error(mounts(program, lambda found, at: found[at].update(read_only=False)), "the mount at %s is malformed" % path)
            self.assert_error(mounts(program, lambda found, at: found[at].update(path="/secrets")), "a workload mounts exactly")
            self.assert_error(mounts(program, lambda found, at: found[at].update(kind="volume")), "a workload mounts exactly")
        # The filter gets no TLS key, the store no DKIM key, and nothing else may sit under /secrets.
        self.assert_error(mounts("rspamd", lambda found, at: found.append(dict(found[at], name="rspamd-tls", path="/secrets/tls"))), "and no other program's keys")
        self.assert_error(mounts("dovecot", lambda found, at: found.append(dict(found[at], name="dovecot-dkim", path="/secrets/dkim"))), "and no other program's keys")
        self.assert_error(mounts("dovecot", lambda found, at: found.append({"kind": "scratch", "path": "/secrets/more", "size_mib": 1, "mode": "0700", "uid": 1000, "gid": 1000})),
                          "mounts something under /secrets that is not an operator secret")
        # A key is never in the revision directory: no profile can put the revision under /secrets or a secret under /revision.
        self.assert_error(mounts("rspamd", lambda found, at: found[at].update(path="/revision/secrets")), "a workload mounts exactly")

    def test_queue_volume_declares_the_free_space_the_largest_message_needs(self):
        def queue(change):
            found = copy.deepcopy(PROFILE["workloads"]["postfix"]["mounts"])
            change(next(m for m in found if m["name"] == "postfix-queue"))
            return self.changed("postfix", mounts=found)
        self.assertGreaterEqual(next(m for m in PROFILE["workloads"]["postfix"]["mounts"] if m["name"] == "postfix-queue")["min_free_mib"], 225)
        self.assert_error(queue(lambda m: m.pop("min_free_mib")), "the volume postfix-queue must declare min_free_mib of at least 225")
        self.assert_error(queue(lambda m: m.update(min_free_mib=224)), "the volume postfix-queue must declare min_free_mib of at least 225")
        self.assert_error(queue(lambda m: m.update(min_free_mib="225")), "the mount at /var/spool/postfix is malformed")
        mounts = copy.deepcopy(PROFILE["workloads"]["dovecot"]["mounts"])
        mounts[0]["min_free_mib"] = 1
        self.assert_error(self.changed("dovecot", mounts=mounts), "only postfix-queue declares min_free_mib")

    def test_the_profile_agrees_with_what_the_renderer_writes(self):
        # The renderer's constants, read from its source: Mail's own build names nothing of the engine's deployment
        # files, so the agreement is held here. A key path the renderer writes is inside the secret of each program
        # that reads it, and the queue volume is declared for the largest message a setting may ask for.
        import re
        source = (ROOT / "src/engine/a/render/mod.rs").read_text()
        constant = lambda name: re.search(r'pub const %s: &str = "([^"]+)";' % name, source).group(1)
        secret = lambda program: [m["path"] for m in PROFILE["workloads"][program]["mounts"] if m["kind"] == "secret"]
        for program in ("postfix", "dovecot"):
            self.assertEqual(secret(program), [constant("TLS_KEY").rsplit("/", 1)[0]], program)
            self.assertEqual(secret(program), [constant("TLS_CERTIFICATE").rsplit("/", 1)[0]], program)
        self.assertEqual(secret("rspamd"), [constant("DKIM_KEYS")])
        self.assertEqual(constant("REVISION"), "/revision/current")
        most = int(re.search(r"pub const MESSAGE_BYTES_MOST: u64 = ([0-9_]+);", source).group(1).replace("_", ""))
        queue = next(m for m in PROFILE["workloads"]["postfix"]["mounts"] if m["name"] == "postfix-queue")
        self.assertGreaterEqual(queue["min_free_mib"] * 1048576, most * 3 // 2)
        self.assertEqual(definitions.QUEUE[2] * 1048576, most * 3 // 2)

    def test_no_definition_passes_against_a_profile_that_fails(self):
        profile = copy.deepcopy(PROFILE)
        profile["workloads"]["dovecot"]["user"] = 0
        document = definitions.compose(profile, REFERENCES)
        self.assert_error(definitions.compose_errors(document, profile), "the profile itself fails")
        self.assert_error(definitions.manifest_errors(definitions.manifests(profile, REFERENCES), profile), "the profile itself fails")


class Compose(Case):
    def errors(self, change, rendered=False):
        document = copy.deepcopy(definitions.compose(PROFILE, REFERENCES))
        if rendered:
            document = as_rendered(document)
        change(document)
        return definitions.compose_errors(document, PROFILE) + definitions.static_errors(document)

    def service(self, program, fragment, **changes):
        def change(document):
            for key, value in changes.items():
                if value is None:
                    document["services"][program].pop(key, None)
                else:
                    document["services"][program][key] = value
        self.assert_error(self.errors(change), fragment)
        self.assert_error(self.errors(change, rendered=True), fragment)

    def test_generated_definition_passes_as_written_and_as_compose_prints_it(self):
        self.assertEqual(self.errors(lambda d: None), [])
        self.assertEqual(self.errors(lambda d: None, rendered=True), [])

    def test_root_or_another_user_fails(self):
        self.service("dovecot", "runs as user '0:0', the profile says 1000:1000", user="0:0")
        self.service("dovecot", "runs as user 'root'", user="root")
        self.service("rspamd", "runs as user None", user=None)
        self.service("postfix", "runs as user '0:0:0'", user="0:0:0")

    def test_writable_root_file_system_fails(self):
        self.service("postfix", "the root file system is not read-only", read_only=False)
        self.service("dovecot", "the root file system is not read-only", read_only=None)

    def test_capabilities_fail(self):
        self.service("rspamd", "does not drop every capability", cap_drop=None)
        self.service("rspamd", "does not drop every capability", cap_drop=["NET_RAW"])
        self.service("rspamd", "adds the capabilities ['NET_ADMIN'], the profile allows []", cap_add=["NET_ADMIN"])
        more = PROFILE["workloads"]["postfix"]["capabilities_added"] + ["NET_BIND_SERVICE"]
        self.service("postfix", "adds the capabilities", cap_add=more)

    def test_gain_of_privilege_fails(self):
        self.service("postfix", "security_opt is not exactly no-new-privileges:true", security_opt=None)
        self.service("postfix", "security_opt is not exactly", security_opt=["no-new-privileges:true", "seccomp:unconfined"])
        self.service("postfix", "holds privileged", privileged=True)

    def test_published_port_fails(self):
        self.service("postfix", "holds ports", ports=["25:25"])
        self.service("postfix", "holds ports", ports=[{"target": 25, "published": "25", "host_ip": "127.0.0.1"}])
        self.service("dovecot", "holds expose", expose=["993"])

    def test_host_namespace_device_or_build_fails(self):
        for key, value in (("network_mode", "host"), ("pid", "host"), ("ipc", "host"), ("devices", ["/dev/kmsg"]), ("build", "."),
                           ("volumes_from", ["other"]), ("sysctls", {"net.ipv4.ip_forward": 1}), ("env_file", ["x.env"]),
                           ("extra_hosts", ["a:1.1.1.1"]), ("entrypoint", ["sh"])):
            self.service("rspamd", "holds " + key, **{key: value})

    def test_another_network_fails(self):
        self.service("postfix", "is on a network other than engine alone", networks=["engine", "default"])
        self.service("postfix", "is on a network other than engine alone", networks={"engine": {"aliases": ["mx"]}})

        def public(document):
            document["networks"]["engine"]["internal"] = False
        self.assert_error(self.errors(public), "the only network must be engine, internal")

        def external(document):
            document["networks"]["engine"]["external"] = True
        self.assert_error(self.errors(external), "the only network must be engine, internal")

        def more(document):
            document["networks"]["public"] = {}
        self.assert_error(self.errors(more), "the only network must be engine, internal")

    def test_host_path_or_another_volume_fails(self):
        volumes = definitions.compose(PROFILE, REFERENCES)["services"]["dovecot"]["volumes"]
        socket = {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}
        self.service("dovecot", "the mounts are not exactly the named volumes", volumes=volumes + [socket])
        self.service("dovecot", "the mounts are not exactly the named volumes", volumes=["/srv/mail:/srv/vmail"])
        writable = copy.deepcopy(volumes)
        writable[1]["read_only"] = False
        self.service("dovecot", "the mounts are not exactly the named volumes", volumes=writable)

        secret = copy.deepcopy(volumes)
        self.assertEqual((secret[2]["source"], secret[2]["target"], secret[2]["read_only"]), ("dovecot-tls", "/secrets/tls", True))
        secret[2]["read_only"] = False
        self.service("dovecot", "the mounts are not exactly the named volumes", volumes=secret)
        self.service("dovecot", "the mounts are not exactly the named volumes", volumes=volumes[:2])
        self.service("dovecot", "the mounts are not exactly the named volumes", volumes=volumes + [{"type": "volume", "source": "rspamd-dkim", "target": "/secrets/dkim", "read_only": True}])

        def host(document):
            document["volumes"]["dovecot-mail"] = {"driver_opts": {"type": "none", "o": "bind", "device": "/srv"}}
        self.assert_error(self.errors(host), "each a plain named volume")

    def test_missing_or_changed_limit_fails(self):
        for key in ("mem_limit", "cpus", "pids_limit"):
            self.service("rspamd", "the limits are", **{key: None})
        self.service("rspamd", "the limits are", mem_limit="64g")
        self.service("rspamd", "the limits are", pids_limit=-1)

    def test_service_that_starts_with_no_engine_selected_fails(self):
        self.service("postfix", "could start with no engine selected", profiles=None)
        self.service("postfix", "could start with no engine selected", profiles=["engine-a", "default"])

    def test_another_service_or_top_level_key_fails(self):
        def agent(document):
            document["services"]["agent"] = dict(document["services"]["rspamd"])
        self.assert_error(self.errors(agent), "the Compose services must be exactly")

        def include(document):
            document["include"] = ["other.yaml"]
        self.assert_error(self.errors(include), "holds something other than name")

    def test_variable_in_the_written_file_fails(self):
        def variable(document):
            document["services"]["dovecot"]["image"] = "docker.io/dovecot/dovecot@$DOVECOT_DIGEST"
        self.assert_error(self.errors(variable), "a variable could change the definition from outside")

    def test_another_command_or_memory_file_system_fails(self):
        self.service("rspamd", "the command is not the one in the profile", command=["/usr/bin/rspamd", "-f"])
        self.service("rspamd", "the memory file systems are not those in the profile", tmpfs=["/tmp:exec,size=8g"])


def as_rendered(document):
    """The shape docker compose config --format json gives the same definition."""
    for service in document["services"].values():
        service["networks"] = {name: None for name in service["networks"]}
        service["mem_limit"] = str(definitions.megabytes(service["mem_limit"]) * 1048576)
        service["entrypoint"] = None
        for volume in service["volumes"]:
            if not volume["read_only"]:
                del volume["read_only"]
    document["networks"]["engine"].update(name="mail-engine-a_engine", ipam={})
    for name in document["volumes"]:
        document["volumes"][name] = {"name": "mail-engine-a_" + name}
    return document


class Manifests(Case):
    def errors(self, change):
        docs = copy.deepcopy(definitions.manifests(PROFILE, REFERENCES))
        change(docs)
        return definitions.manifest_errors(docs, PROFILE)

    def workload(self, program, fragment, change):
        def apply(docs):
            for doc in docs:
                if (doc["kind"], doc["metadata"]["name"]) == ("StatefulSet", "mail-engine-a-" + program):
                    change(doc["spec"]["template"]["spec"])
        self.assert_error(self.errors(apply), fragment)

    def test_generated_manifests_pass(self):
        self.assertEqual(self.errors(lambda docs: None), [])
        kinds = sorted(d["kind"] for d in definitions.manifests(PROFILE, REFERENCES))
        self.assertEqual(kinds, ["NetworkPolicy"] * 4 + ["Service"] * 3 + ["StatefulSet"] * 3)

    def rendered(self, change=None, dovecot="10.43.24.24", rspamd="10.43.113.32", resolver="192.0.2.53"):
        """The manifests as helm template prints them for those values, with one change, and the check's errors."""
        text = images.json.dumps(definitions.manifests(PROFILE, REFERENCES))
        for expression, value in ((definitions.ADDRESSES["dovecot"], dovecot), (definitions.ADDRESSES["rspamd"], rspamd), (definitions.RESOLVER, resolver)):
            text = text.replace(expression, value)
        docs = images.json.loads(text)
        if change:
            change(docs)
        return definitions.manifest_errors(docs, PROFILE)

    def test_manifests_with_the_operators_addresses_pass(self):
        self.assertEqual(self.rendered(), [])
        self.assertEqual(self.rendered(dovecot="10.0.0.1", rspamd="10.0.0.2", resolver="10.0.0.3"), [])

    def test_address_that_is_not_one_ipv4_address_or_is_used_twice_fails(self):
        for value in ("dovecot", "10.43.24", "10.43.24.24/32", "0.0.0.0/0", "::1", "10.43.24.256", "None", ""):
            self.assert_error(self.rendered(dovecot=value), "Service mail-engine-a-dovecot: is not the generated cluster-internal Service")
            self.assert_error(self.rendered(resolver=value), "the name lookup is not the generated one")
        self.assert_error(self.rendered(dovecot="10.43.0.9", rspamd="10.43.0.9"), "are not different addresses")

    def pod_of(self, docs, program):
        return next(d for d in docs if (d["kind"], d["metadata"]["name"]) == ("StatefulSet", "mail-engine-a-" + program))["spec"]["template"]["spec"]

    def test_host_alias_to_another_address_or_name_fails(self):
        message = "StatefulSet mail-engine-a-postfix: the name lookup is not the generated one"
        self.assert_error(self.rendered(lambda docs: self.pod_of(docs, "postfix")["hostAliases"][0].update(ip="192.0.2.25")), message)
        self.assert_error(self.rendered(lambda docs: self.pod_of(docs, "postfix")["hostAliases"][0].update(hostnames=["dovecot", "peer.test"])), message)
        self.assert_error(self.rendered(lambda docs: self.pod_of(docs, "postfix")["hostAliases"].append({"ip": "192.0.2.25", "hostnames": ["relay"]})), message)
        self.assert_error(self.rendered(lambda docs: self.pod_of(docs, "postfix").pop("hostAliases")), message)
        # The addresses of the two workloads swapped: each alias no longer names the Service of its own workload.
        def swapped(docs):
            aliases = self.pod_of(docs, "postfix")["hostAliases"]
            aliases[0]["ip"], aliases[1]["ip"] = aliases[1]["ip"], aliases[0]["ip"]
        self.assert_error(self.rendered(swapped), message)
        self.assert_error(self.rendered(lambda docs: self.pod_of(docs, "dovecot").update(hostAliases=[{"ip": "10.43.113.32", "hostnames": ["rspamd"]}])),
                          "StatefulSet mail-engine-a-dovecot: the name lookup is not the generated one")

    def test_cluster_resolver_search_list_or_second_resolver_fails(self):
        for program in definitions.PROGRAMS:
            message = "StatefulSet mail-engine-a-%s: the name lookup is not the generated one" % program
            self.assert_error(self.rendered(lambda docs: self.pod_of(docs, program).update(dnsPolicy="ClusterFirst")), message)
            self.assert_error(self.rendered(lambda docs: self.pod_of(docs, program).pop("dnsPolicy")), message)
            self.assert_error(self.rendered(lambda docs: self.pod_of(docs, program).pop("dnsConfig")), message)
            self.assert_error(self.rendered(lambda docs: self.pod_of(docs, program)["dnsConfig"]["nameservers"].append("10.43.0.10")), message)
            self.assert_error(self.rendered(lambda docs: self.pod_of(docs, program)["dnsConfig"].update(searches=["svc.cluster.local"])), message)
        self.assert_error(self.rendered(lambda docs: self.pod_of(docs, "rspamd")["dnsConfig"].update(nameservers=["192.0.2.54"])), "the pods ask different resolvers")

    def test_written_chart_may_hold_only_the_address_expressions_where_the_generator_writes_them(self):
        import tempfile
        generated = definitions.generate(DATA, PROFILE)
        def chart(change):
            with tempfile.TemporaryDirectory() as work:
                for path, content in generated.items():
                    if path.startswith("chart/"):
                        target = pathlib.Path(work, path[6:])
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_text(change(content) if path.endswith(images.CHART_TEMPLATE) else content)
                try:
                    return definitions.manifest_errors(images.chart_documents(work), PROFILE)
                except ValueError as failure:
                    return [str(failure)]
        self.assertEqual(chart(lambda text: text), [])
        refused = "not one gated block of documents without template actions"
        image = REFERENCES["dovecot"]
        self.assert_error(chart(lambda text: text.replace('"%s"' % image, '"{{ .Values.image }}"')), refused)
        self.assert_error(chart(lambda text: text.replace('"port": 2424', '"port": {{ .Values.port }}')), refused)
        self.assert_error(chart(lambda text: text.replace('"dnsPolicy": "None"', '"dnsPolicy": "{{ .Values.resolver }}"')), refused)
        self.assert_error(chart(lambda text: text.replace('"type": "ClusterIP"', '"type": "{{ .Values.addresses.dovecot }}"')), refused)
        self.assert_error(chart(lambda text: text.replace('"clusterIP": "None"', '"clusterIP": "{{ .Values.addresses.rspamd }}"')),
                          "Service mail-engine-a-postfix: is not the generated cluster-internal Service")
        # An expression where another one belongs: the store's Service at the filter's address.
        self.assert_error(chart(lambda text: text.replace('"clusterIP": "{{ .Values.addresses.dovecot }}"', '"clusterIP": "{{ .Values.addresses.rspamd }}"')),
                          "Service mail-engine-a-dovecot: is not the generated cluster-internal Service")

    def test_root_or_another_user_fails(self):
        self.workload("dovecot", "runs as user 0", lambda pod: pod["securityContext"].update(runAsUser=0))
        self.workload("dovecot", "runAsNonRoot is False", lambda pod: pod["securityContext"].update(runAsNonRoot=False))
        self.workload("rspamd", "runAsNonRoot is None", lambda pod: pod["securityContext"].pop("runAsNonRoot"))
        self.workload("rspamd", "container securityContext: holds runAsUser", lambda pod: pod["containers"][0]["securityContext"].update(runAsUser=0))
        self.workload("postfix", "volume group 0", lambda pod: pod["securityContext"].update(fsGroup=0))

    def test_writable_root_file_system_fails(self):
        self.workload("postfix", "the root file system is not read-only", lambda pod: pod["containers"][0]["securityContext"].update(readOnlyRootFilesystem=False))
        self.workload("postfix", "the root file system is not read-only", lambda pod: pod["containers"][0]["securityContext"].pop("readOnlyRootFilesystem"))

    def test_capabilities_and_privilege_fail(self):
        self.workload("rspamd", "adds the capabilities ['NET_ADMIN']", lambda pod: pod["containers"][0]["securityContext"]["capabilities"].update(add=["NET_ADMIN"]))
        self.workload("rspamd", "does not drop every capability", lambda pod: pod["containers"][0]["securityContext"].pop("capabilities"))
        self.workload("postfix", "adds the capabilities", lambda pod: pod["containers"][0]["securityContext"]["capabilities"]["add"].append("SYS_ADMIN"))
        self.workload("dovecot", "may gain privilege or is privileged", lambda pod: pod["containers"][0]["securityContext"].update(allowPrivilegeEscalation=True))
        self.workload("dovecot", "may gain privilege or is privileged", lambda pod: pod["containers"][0]["securityContext"].update(privileged=True))
        self.workload("dovecot", "the seccomp profile is not RuntimeDefault", lambda pod: pod["securityContext"].update(seccompProfile={"type": "Unconfined"}))

    def test_host_namespace_port_or_path_fails(self):
        self.workload("postfix", "pod: holds hostNetwork", lambda pod: pod.update(hostNetwork=True))
        self.workload("postfix", "pod: holds hostPID", lambda pod: pod.update(hostPID=True))
        self.workload("postfix", "container: holds ports", lambda pod: pod["containers"][0].update(ports=[{"containerPort": 25, "hostPort": 25}]))
        self.workload("dovecot", "a host path", lambda pod: pod["volumes"].append({"name": "host", "hostPath": {"path": "/"}}))

        def host_path(pod):
            pod["volumes"][0] = {"name": pod["volumes"][0]["name"], "hostPath": {"path": "/srv/mail"}}
        self.workload("dovecot", "a host path", host_path)
        self.workload("dovecot", "a host path", lambda pod: pod["containers"][0]["volumeMounts"][1].update(readOnly=False))

    def test_operator_secret_is_a_named_read_only_secret_and_nothing_else(self):
        for program, name in (("postfix", "postfix-tls"), ("dovecot", "dovecot-tls"), ("rspamd", "rspamd-dkim")):
            pod = next(d for d in definitions.manifests(PROFILE, REFERENCES) if (d["kind"], d["metadata"]["name"]) == ("StatefulSet", "mail-engine-a-" + program))["spec"]["template"]["spec"]
            secrets = [v for v in pod["volumes"] if "secret" in v]
            self.assertEqual(secrets, [{"name": name, "secret": {"secretName": "mail-engine-a-" + name, "defaultMode": 0o440}}])
            self.assertIn({"name": name, "mountPath": "/secrets/" + name.split("-")[1], "readOnly": True}, pod["containers"][0]["volumeMounts"])

            def volume(pod, change):
                change(next(v for v in pod["volumes"] if "secret" in v))
            message = "another secret, a projected or another volume is refused"
            self.workload(program, message, lambda pod: volume(pod, lambda v: v["secret"].update(secretName="mail-engine-a-other")))
            self.workload(program, message, lambda pod: volume(pod, lambda v: v["secret"].update(defaultMode=0o444)))
            self.workload(program, message, lambda pod: volume(pod, lambda v: v["secret"].update(optional=True)))
            self.workload(program, message, lambda pod: next(m for m in pod["containers"][0]["volumeMounts"] if m["name"] == name).update(readOnly=False))
            self.workload(program, message, lambda pod: pod["volumes"].append({"name": "more", "secret": {"secretName": "mail-engine-a-postfix-tls"}}))
            self.workload(program, message, lambda pod: pod["volumes"].append({"name": "token", "projected": {"sources": []}}))

    def test_another_container_fails(self):
        self.workload("rspamd", "pod: holds initContainers", lambda pod: pod.update(initContainers=[{"name": "i", "image": "x"}]))
        self.workload("rspamd", "exactly one container", lambda pod: pod["containers"].append(dict(pod["containers"][0], name="agent")))
        self.workload("rspamd", "mounts a service account token", lambda pod: pod.update(automountServiceAccountToken=True))

    def test_missing_or_changed_limit_fails(self):
        self.workload("rspamd", "the limits and requests are", lambda pod: pod["containers"][0].pop("resources"))
        self.workload("rspamd", "the limits and requests are", lambda pod: pod["containers"][0]["resources"].pop("limits"))
        self.workload("rspamd", "the limits and requests are", lambda pod: pod["containers"][0]["resources"]["limits"].update(memory="64Gi"))

    def test_published_service_or_another_kind_fails(self):
        def service(change):
            def apply(docs):
                change(next(d for d in docs if d["kind"] == "Service"))
            return self.errors(apply)
        message = "is not the generated cluster-internal Service"
        self.assert_error(service(lambda d: d["spec"].update(type="NodePort", ports=[{"port": 25, "nodePort": 30025}])), message)
        self.assert_error(service(lambda d: d["spec"].update(type="LoadBalancer")), message)
        self.assert_error(service(lambda d: d["spec"].update(externalIPs=["192.0.2.1"])), message)
        # Every Service, in the form helm template prints: the transport's has no port at all, the store's and the
        # filter's exactly the ports of their links, on a cluster-internal address.
        def named(program, change):
            def apply(docs):
                change(next(d for d in docs if (d["kind"], d["metadata"]["name"]) == ("Service", "mail-engine-a-" + program))["spec"])
            return self.rendered(apply)
        ports = {program: [p["port"] for p in next(d for d in definitions.manifests(PROFILE, REFERENCES)
                                                   if (d["kind"], d["metadata"]["name"]) == ("Service", "mail-engine-a-" + program))["spec"].get("ports", [])]
                 for program in definitions.PROGRAMS}
        self.assertEqual(ports, {"postfix": [], "dovecot": [2424, 12345], "rspamd": [11332]})
        smtp = {"name": "smtp", "protocol": "TCP", "port": 25, "targetPort": 2525}
        self.assert_error(named("postfix", lambda spec: spec.update(ports=[smtp])), "Service mail-engine-a-postfix: " + message)
        self.assert_error(named("postfix", lambda spec: spec.update(clusterIP="10.43.0.25", ports=[smtp])), "Service mail-engine-a-postfix: " + message)
        self.assert_error(named("dovecot", lambda spec: spec["ports"].append({"name": "imaps", "protocol": "TCP", "port": 993, "targetPort": 10993})), "Service mail-engine-a-dovecot: " + message)
        self.assert_error(named("dovecot", lambda spec: spec["ports"][0].update(nodePort=30024)), "Service mail-engine-a-dovecot: " + message)
        self.assert_error(named("dovecot", lambda spec: spec.update(type="NodePort")), "Service mail-engine-a-dovecot: " + message)
        self.assert_error(named("rspamd", lambda spec: spec.update(type="LoadBalancer")), "Service mail-engine-a-rspamd: " + message)
        self.assert_error(named("rspamd", lambda spec: spec.update(externalIPs=["192.0.2.1"])), "Service mail-engine-a-rspamd: " + message)
        self.assert_error(named("rspamd", lambda spec: spec.update(externalTrafficPolicy="Local")), "Service mail-engine-a-rspamd: " + message)
        self.assert_error(named("rspamd", lambda spec: spec.update(loadBalancerIP="192.0.2.1")), "Service mail-engine-a-rspamd: " + message)
        self.assert_error(named("rspamd", lambda spec: spec["ports"][0].update(port=11334, targetPort=11334)), "Service mail-engine-a-rspamd: " + message)
        self.assert_error(named("rspamd", lambda spec: spec.update(selector={})), "Service mail-engine-a-rspamd: " + message)
        ingress = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": "mail"}, "spec": {}}
        self.assert_error(self.errors(lambda docs: docs.append(ingress)), "Ingress mail is not one of the engine's objects")
        self.assert_error(self.errors(lambda docs: docs.pop()), "is missing")
        self.assert_error(self.errors(lambda docs: docs.append(copy.deepcopy(docs[1]))), "is given twice")

    def test_opened_network_policy_fails(self):
        def policy(name, change):
            def apply(docs):
                change(next(d for d in docs if (d["kind"], d["metadata"]["name"]) == ("NetworkPolicy", name))["spec"])
            return self.errors(apply) + self.rendered(apply)
        def refused(name, change):
            errors = policy(name, change)
            self.assertEqual(len([e for e in errors if e.startswith("NetworkPolicy %s: is not the generated policy" % name)]), 2, errors)
        everyone, cluster_dns = {"ipBlock": {"cidr": "0.0.0.0/0"}}, {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}
        dns = {"to": [cluster_dns], "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}
        # The policy that closes every pod of the engine opens nothing.
        refused("mail-engine-a", lambda spec: spec.update(egress=[{}]))
        refused("mail-engine-a", lambda spec: spec.update(ingress=[{}]))
        refused("mail-engine-a", lambda spec: spec.update(egress=[dns]))
        refused("mail-engine-a", lambda spec: spec.update(policyTypes=["Ingress"]))
        refused("mail-engine-a", lambda spec: spec.pop("egress"))
        refused("mail-engine-a", lambda spec: spec.update(podSelector={"matchLabels": {"app.kubernetes.io/name": "nothing"}}))
        self.assert_error(self.errors(lambda docs: docs.pop(0)), "NetworkPolicy mail-engine-a is missing")
        # Each workload's policy opens the links of the profile and nothing else: no name lookup, no address block,
        # no namespace, no other port, no other peer, no link in the other direction.
        for program in definitions.PROGRAMS:
            name = "mail-engine-a-" + program
            refused(name, lambda spec: spec["egress"].append(dns))
            refused(name, lambda spec: spec["egress"].append({"to": [everyone]}))
            refused(name, lambda spec: spec["egress"].append({"to": [{"ipBlock": {"cidr": "192.0.2.53/32"}}], "ports": [{"protocol": "UDP", "port": 53}]}))
            refused(name, lambda spec: spec["ingress"].append({"from": [everyone]}))
            refused(name, lambda spec: spec["ingress"].append({"from": [{"namespaceSelector": {}}]}))
            refused(name, lambda spec: spec["ingress"].append({"from": [{"podSelector": {}}], "ports": [{"protocol": "TCP", "port": 2525}]}))
            refused(name, lambda spec: spec.update(policyTypes=["Ingress"]))
            refused(name, lambda spec: spec.update(policyTypes=["Egress"]))
        refused("mail-engine-a-postfix", lambda spec: spec["egress"][0]["ports"].append({"protocol": "TCP", "port": 10993}))
        refused("mail-engine-a-postfix", lambda spec: spec["egress"][0].pop("ports"))
        refused("mail-engine-a-postfix", lambda spec: spec["egress"][0]["to"].append(cluster_dns))
        refused("mail-engine-a-postfix", lambda spec: spec["egress"][1]["ports"][0].update(port=11334))
        refused("mail-engine-a-dovecot", lambda spec: spec["ingress"][0].pop("ports"))
        refused("mail-engine-a-dovecot", lambda spec: spec["ingress"][0]["from"].append({"podSelector": {"matchLabels": {"app.kubernetes.io/name": "mail-engine-a-rspamd"}}}))
        refused("mail-engine-a-dovecot", lambda spec: spec["ingress"][0]["ports"].append({"protocol": "TCP", "port": 10993}))
        refused("mail-engine-a-rspamd", lambda spec: spec["ingress"][0]["from"][0].update(namespaceSelector={}))
        self.assert_error(self.errors(lambda docs: docs.pop(2)), "NetworkPolicy mail-engine-a-dovecot is missing")
        extra = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "mail-engine-a-lookup"},
                 "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [dns]}}
        self.assert_error(self.errors(lambda docs: docs.append(extra)), "NetworkPolicy mail-engine-a-lookup is not one of the engine's objects")

    def test_generated_policies_open_exactly_the_links_of_the_profile(self):
        docs = {d["metadata"]["name"]: d["spec"] for d in definitions.manifests(PROFILE, REFERENCES) if d["kind"] == "NetworkPolicy"}
        self.assertEqual(docs["mail-engine-a"]["ingress"] + docs["mail-engine-a"]["egress"], [])
        opened = set()
        for program in definitions.PROGRAMS:
            spec = docs["mail-engine-a-" + program]
            self.assertEqual(spec["policyTypes"], ["Ingress", "Egress"])
            for direction, key in (("ingress", "from"), ("egress", "to")):
                for rule in spec[direction]:
                    self.assertEqual(set(rule), {key, "ports"})
                    self.assertEqual([set(peer) for peer in rule[key]], [{"podSelector"}])
                    other = rule[key][0]["podSelector"]["matchLabels"]["app.kubernetes.io/name"].replace("mail-engine-a-", "")
                    for port in rule["ports"]:
                        self.assertEqual(port["protocol"], "TCP")
                        opened.add((direction, other, program, port["port"]) if direction == "ingress" else (direction, program, other, port["port"]))
        self.assertEqual(opened, {(d,) + link for d in ("ingress", "egress") for link in definitions.LINKS})
        self.assertEqual(definitions.LINKS, (("postfix", "dovecot", 2424), ("postfix", "dovecot", 12345), ("postfix", "rspamd", 11332)))

    def test_profile_with_another_link_fails(self):
        def links(change):
            profile = copy.deepcopy(PROFILE)
            change(profile["network"])
            return definitions.profile_errors(profile)
        message = "the links between the workloads are not exactly"
        self.assert_error(links(lambda n: n["links"].append({"from": "rspamd", "to": "postfix", "port": 2525, "what": "x"})), message)
        self.assert_error(links(lambda n: n["links"].append({"from": "postfix", "to": "resolver", "port": 53, "what": "name lookup"})), message)
        self.assert_error(links(lambda n: n["links"][0].update(port=10993)), message)
        self.assert_error(links(lambda n: n["links"].pop()), message)
        self.assert_error(links(lambda n: n["links"][0].pop("what")), "a link holds from, to, a port and what it carries")
        self.assert_error(links(lambda n: n.update(dns=True)), "network holds a statement and the links")
        profile = copy.deepcopy(PROFILE)
        profile.pop("network")
        self.assert_error(definitions.profile_errors(profile), "wrong schema or top-level keys")
        # And the profile's ports are the renderer's.
        import re
        source = (ROOT / "src/engine/a/render/mod.rs").read_text()
        port = lambda name: int(re.search(r"pub const %s: u16 = ([0-9_]+);" % name, source).group(1).replace("_", ""))
        self.assertEqual([(link["to"], link["port"]) for link in PROFILE["network"]["links"]],
                         [("dovecot", port("DELIVERY")), ("dovecot", port("SIGN_IN")), ("rspamd", port("FILTER"))])


class Generated(Case):
    def tree(self, work, change=None):
        """A copy of the files this check reads, with one generated file changed."""
        for path in [images.LOCK, images.BASELINE, definitions.PROFILE, "prds/0093-engine-a-licence-review.md",
                     "tools/parity/postfix.Dockerfile", "tools/parity/postfix-debs.sha256"] + ["parity/engine-licences/%s.json" % p for p in images.PROGRAMS]:
            target = pathlib.Path(work, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / path).read_bytes())
        for path, content in definitions.generate(DATA, PROFILE).items():
            target = pathlib.Path(work, definitions.DIRECTORY, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(change(path, content) if change else content)
        return work

    def test_committed_definitions_equal_what_the_lock_generates(self):
        self.assertEqual(definitions.shipped_errors(ROOT, definitions.generate(DATA, PROFILE)), [])
        self.assertEqual(quiet(definitions.main, ["definitions.py", "check", str(ROOT)]), 0)

    def test_image_changed_in_a_definition_without_the_lock_is_refused(self):
        dovecot = REFERENCES["dovecot"]
        cases = {"a tag": "docker.io/dovecot/dovecot:2.4.5", "another digest": "docker.io/dovecot/dovecot@" + OTHER,
                 "another repository": dovecot.replace("docker.io/", "registry.example.test/"),
                 "a tag beside the digest": dovecot.replace("@", ":2.4.5@")}
        for file, form in (("compose.yaml", "--compose-file"), ("chart/" + images.CHART_TEMPLATE, "--chart")):
            for name, reference in cases.items():
                with tempfile.TemporaryDirectory() as work:
                    root = self.tree(work, lambda path, content: content.replace(dovecot, reference) if path == file else content)
                    target = pathlib.Path(root, definitions.DIRECTORY, file if form == "--compose-file" else "chart")
                    # The CI check: the shipped file is not what the lock generates.
                    self.assert_error(definitions.shipped_errors(root, definitions.generate(DATA, PROFILE)),
                                      "%s/%s differs from what" % (definitions.DIRECTORY, file))
                    self.assertEqual(quiet(definitions.main, ["definitions.py", "check", root]), 1, name)
                    # The admission check, which reads only the definition and the lock.
                    errors = images.admit(images.load(root), images.found_images(form, target))
                    self.assertTrue(any(reference in e for e in errors), (name, errors))
                    self.assertEqual(quiet(images.main, ["images.py", "admit", root, form, str(target)]), 1, name)

    def test_lock_changed_without_regenerating_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            root = self.tree(work)
            lock = pathlib.Path(root, images.LOCK)
            lock.write_text(lock.read_text().replace(DATA["lock"]["images"]["rspamd"]["manifests"]["linux/amd64"], OTHER))
            self.assertEqual(quiet(definitions.main, ["definitions.py", "check", root]), 1)
            changed = images.load(root)
            self.assert_error(definitions.shipped_errors(root, definitions.generate(changed, PROFILE)), "compose.yaml differs from what")

    def test_file_that_is_not_generated_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            root = self.tree(work)
            pathlib.Path(root, definitions.DIRECTORY, "override.yaml").write_text("services: {}\n")
            self.assert_error(definitions.shipped_errors(root, definitions.generate(DATA, PROFILE)), "override.yaml is not a generated file")
            pathlib.Path(root, definitions.DIRECTORY, "override.yaml").unlink()
            pathlib.Path(root, definitions.DIRECTORY, "chart/values.yaml").unlink()
            self.assert_error(definitions.shipped_errors(root, definitions.generate(DATA, PROFILE)), "chart/values.yaml is missing from what")

    def test_chart_has_one_value_and_no_value_for_an_image(self):
        generated = definitions.generate(DATA, PROFILE)
        schema = images.parse_json(generated["chart/values.schema.json"])
        self.assertEqual(sorted(schema["properties"]), ["addresses", "engine", "resolver"])
        self.assertEqual(schema["properties"]["engine"], {"enum": ["none", "a"]})
        self.assertIs(schema["additionalProperties"], False)
        self.assertIs(schema["properties"]["addresses"]["additionalProperties"], False)
        self.assertEqual(sorted(schema["properties"]["addresses"]["properties"]), ["dovecot", "rspamd"])
        # Every value besides the selection is one IPv4 address and nothing else, so none can carry a name, a port,
        # a range or a piece of a manifest.
        import re
        given = [schema["then"]["properties"]["resolver"]] + list(schema["then"]["properties"]["addresses"]["properties"].values())
        self.assertEqual(len(given), 3)
        for value in given:
            self.assertEqual(set(value), {"type", "pattern"})
            for good in ("10.43.24.24", "192.0.2.53", "0.0.0.0", "255.255.255.255"):
                self.assertTrue(re.search(value["pattern"], good), good)
            for bad in ("", "10.43.24", "10.43.24.24/32", "10.43.24.256", "dovecot", "10.43.24.24\n", '10.43.24.24", "x": "y', "::1", "010.1.1.1", "1.1.1.1 "):
                self.assertFalse(re.search(value["pattern"].replace("$", r"\Z"), bad), bad)
        self.assertEqual(images.documents(generated["chart/values.yaml"], "values"), [{"engine": "none", "addresses": {"dovecot": "", "rspamd": ""}, "resolver": ""}])
        template = generated["chart/" + images.CHART_TEMPLATE]
        # The gate, and the three addresses where the generator writes them: two Services, two host aliases, three pods.
        self.assertEqual(template.count("{{"), 2 + 2 + 2 + 3)
        self.assertEqual(template.count("{{ .Values."), 7)
        self.assertTrue(template.startswith(images.GATE + "\n"))

    def test_image_record_puts_the_built_digest_in_the_definitions(self):
        record = {"schema": 1, "prd": "0093", "requirement": "E-34", "statement": "synthetic", "lock_sha256": DATA["lock_sha256"],
                  "platform": "linux/amd64", "images": {"postfix": {
                      "repository": "mail-engine-a-registry:5000/postfix", "digest": "sha256:" + "b" * 64,
                      "inputs_sha256": DATA["lock"]["images"]["postfix"]["build"]["inputs_sha256"]}}}
        generated = definitions.generate(DATA, PROFILE, record)
        document = images.documents(generated["compose.yaml"], "compose")[0]
        self.assertEqual(document["services"]["postfix"]["image"], "mail-engine-a-registry:5000/postfix@sha256:" + "b" * 64)
        self.assertEqual(images.admit(DATA, images.compose_images(document), record), [])
        self.assertEqual(definitions.compose_errors(document, PROFILE), [])
        # The same definitions without the record are refused, and so are the committed ones with it.
        self.assertTrue(images.admit(DATA, images.compose_images(document)))
        committed = images.documents(definitions.generate(DATA, PROFILE)["compose.yaml"], "compose")[0]
        self.assertTrue(images.admit(DATA, images.compose_images(committed), record))

    def test_every_definition_marks_the_revision_directory_as_a_placeholder(self):
        generated = definitions.generate(DATA, PROFILE)
        self.assertIn("PLACEHOLDER", generated["compose.yaml"])
        self.assertEqual(generated["chart/" + images.CHART_TEMPLATE].count("PLACEHOLDER"), 4)
        for program in definitions.PROGRAMS:
            command = PROFILE["workloads"][program]["command"]
            self.assertTrue(any(part.startswith("/revision/current/" + program) for part in command), command)


if __name__ == "__main__":
    unittest.main()
