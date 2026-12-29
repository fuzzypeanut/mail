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
RECORD = {"schema": 1, "prd": "0093", "requirement": "E-34", "statement": "synthetic", "lock_sha256": DATA["lock_sha256"], "platform": "linux/amd64",
          "images": {name: {"repository": "mail-engine-a-registry:5000/" + name, "digest": "sha256:" + letter * 64,
                            "inputs_sha256": DATA["lock"]["images"][name]["build"]["inputs_sha256"]} for name, letter in (("postfix", "b"), ("agent", "c"))}}


def quiet(main, argv):
    with contextlib.redirect_stdout(io.StringIO()):
        return main(argv)


class Case(unittest.TestCase):
    def assert_error(self, errors, fragment):
        self.assertTrue(any(fragment in e for e in errors), "expected an error containing %r, got %r" % (fragment, errors))


class Profile(Case):
    def changed(self, of, **changes):
        profile = copy.deepcopy(PROFILE)
        profile["workloads"][of].update(changes)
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
        self.assert_error(self.changed("rspamd", program=["/usr/bin/rspamd", "-f"]), "rspamd: the program must take the configuration from /revision/current/")
        self.assert_error(self.changed("rspamd", program=[]), "rspamd: the program must take the configuration from /revision/current/")
        mounts = [m for m in PROFILE["workloads"]["rspamd"]["mounts"] if m["kind"] != "revision"]
        self.assert_error(self.changed("rspamd", mounts=mounts), "exactly one revision directory at /revision")
        # The revision volume is writable in its workload, where the agent stages it, and it is that one volume at
        # that one path: a workload cannot be given another program's revisions or a second directory.
        for change in ({"read_only": True}, {"name": "postfix-revision"}, {"path": "/revision/current"}, {"path": "/config"}, {"name": "rspamd-other"}):
            mounts = copy.deepcopy(PROFILE["workloads"]["rspamd"]["mounts"])
            self.assertEqual(mounts[0]["kind"], "revision")
            mounts[0].update(change)
            self.assert_error(self.changed("rspamd", mounts=mounts), "rspamd: the mount at %s is malformed" % mounts[0]["path"])
        mounts = copy.deepcopy(PROFILE["workloads"]["rspamd"]["mounts"])
        mounts.append(dict(mounts[0], path="/revision2"))
        self.assert_error(self.changed("rspamd", mounts=mounts), "exactly one revision directory at /revision")

    def test_missing_limit_or_system_mount_fails(self):
        self.assert_error(self.changed("dovecot", limits={"cpu_millis": 1000, "memory_mib": 512}), "limits holds a positive")
        self.assert_error(self.changed("dovecot", limits={"cpu_millis": 1000, "cpu_reserved_millis": 1000, "memory_mib": 0, "pids": 1}), "limits holds a positive")
        self.assert_error(self.changed("dovecot", limits={"cpu_millis": 500, "cpu_reserved_millis": 1000, "memory_mib": 512, "pids": 1}), "limits holds a positive")
        mounts = copy.deepcopy(PROFILE["workloads"]["dovecot"]["mounts"])
        mounts[0]["path"] = "/etc/dovecot"
        self.assert_error(self.changed("dovecot", mounts=mounts), "outside the system directories")

    def test_keys_come_only_from_the_workloads_own_read_only_operator_secret(self):
        def mounts(program, change, which=0):
            found = copy.deepcopy(PROFILE["workloads"][program]["mounts"])
            change(found, [i for i, m in enumerate(found) if m["kind"] == "secret"][which])
            return self.changed(program, mounts=found)
        for program, name, path in (("postfix", "postfix-tls", "/secrets/tls"), ("dovecot", "dovecot-tls", "/secrets/tls"), ("rspamd", "rspamd-dkim", "/secrets/dkim")):
            secret = [m for m in PROFILE["workloads"][program]["mounts"] if m["kind"] == "secret"]
            # Exactly two: the program's own, and its agent's.
            self.assertEqual([(m["name"], m["path"], m["read_only"]) for m in secret], [(name, path, True), (program + "-agent", "/secrets/agent", True)])
            for which, at in ((0, path), (1, "/secrets/agent")):
                self.assert_error(mounts(program, lambda found, at: found.pop(at), which), "%s: mounts the operator secrets" % program)
                self.assert_error(mounts(program, lambda found, at: found[at].update(read_only=False), which), "the mount at %s is malformed" % at)
                self.assert_error(mounts(program, lambda found, at: found[at].update(path="/secrets"), which), "a workload mounts exactly")
                self.assert_error(mounts(program, lambda found, at: found[at].update(kind="volume"), which), "a workload mounts exactly")
            # The agent's secret at another path, under another name, or another workload's agent secret.
            self.assert_error(mounts(program, lambda found, at: found[at].update(path="/secrets/control"), 1), "a workload mounts exactly")
            self.assert_error(mounts(program, lambda found, at: found[at].update(path="/agent/secret"), 1), "a workload mounts exactly")
            self.assert_error(mounts(program, lambda found, at: found[at].update(name=program + "-control"), 1), "a workload mounts exactly")
            self.assert_error(mounts(program, lambda found, at: found[at].update(name="mail-agent"), 1), "the mount at /secrets/agent is malformed")
            # A third secret.
            self.assert_error(mounts(program, lambda found, at: found.append(dict(found[at], name=program + "-more", path="/secrets/more"))), "and no other program's keys")
            self.assert_error(mounts(program, lambda found, at: found.append(dict(found[at], name=program + "-ca", path="/srv/ca"))), "and no other program's keys")
        # The filter gets no TLS key, the store no DKIM key, and nothing else may sit under /secrets.
        self.assert_error(mounts("rspamd", lambda found, at: found.append(dict(found[at], name="rspamd-tls", path="/secrets/tls"))), "and no other program's keys")
        self.assert_error(mounts("dovecot", lambda found, at: found.append(dict(found[at], name="dovecot-dkim", path="/secrets/dkim"))), "and no other program's keys")
        self.assert_error(mounts("dovecot", lambda found, at: found.append({"kind": "scratch", "path": "/secrets/more", "size_mib": 1, "mode": "0700", "uid": 1000, "gid": 1000})),
                          "mounts something under /secrets that is not an operator secret")
        # A key is never in the revision directory: no profile can put the revision under /secrets or a secret under /revision.
        self.assert_error(mounts("rspamd", lambda found, at: found[at].update(path="/revision/secrets")), "a workload mounts exactly")

    def test_the_agent_is_the_first_process_and_its_volume_is_read_only(self):
        for program in definitions.PROGRAMS:
            workload = PROFILE["workloads"][program]
            self.assertEqual(workload["command"], ["/agent/fp-mail-engine-agent", "run", program])
            message = "%s: the command must be the agent's, /agent/fp-mail-engine-agent run %s" % (program, program)
            for command in (workload["program"], ["/agent/fp-mail-engine-agent", "run"], ["/agent/fp-mail-engine-agent", "run", program, "--shell"],
                            ["/agent/fp-mail-engine-agent", "install", "/agent"], ["/agent/fp-mail-engine-agent", "run", "other"],
                            ["sh", "-c", "/agent/fp-mail-engine-agent run " + program], ["/tmp/fp-mail-engine-agent", "run", program], "/agent/fp-mail-engine-agent run " + program):
                self.assert_error(self.changed(program, command=command), message)
            self.assert_error(self.changed(program, program=workload["command"]), "the program must take the configuration from /revision/current/")
            without = copy.deepcopy(workload)
            del without["program"]
            profile = copy.deepcopy(PROFILE)
            profile["workloads"][program] = without
            self.assert_error(definitions.profile_errors(profile), "%s: a workload holds exactly" % program)

            def agent(change):
                found = copy.deepcopy(workload["mounts"])
                change(found, next(i for i, m in enumerate(found) if m["kind"] == "agent"))
                return self.changed(program, mounts=found)
            self.assertEqual([(m["name"], m["path"], m["read_only"]) for m in workload["mounts"] if m["kind"] == "agent"], [("agent", "/agent", True)])
            self.assert_error(agent(lambda found, at: found[at].update(read_only=False)), "%s: the mount at /agent is malformed" % program)
            self.assert_error(agent(lambda found, at: found[at].update(name=program + "-agent")), "%s: the mount at /agent is malformed" % program)
            self.assert_error(agent(lambda found, at: found[at].update(path="/usr/local/bin")), "%s: the mount at /usr/local/bin is malformed" % program)
            self.assert_error(agent(lambda found, at: found[at].update(kind="volume")), "%s: the mount at /agent is malformed" % program)
            self.assert_error(agent(lambda found, at: found.pop(at)), "%s: a workload mounts the agent volume exactly once, read-only at /agent" % program)
            self.assert_error(agent(lambda found, at: found.append(dict(found[at], path="/agent2"))), "%s: the mount at /agent2 is malformed" % program)
            self.assert_error(agent(lambda found, at: found.append({"kind": "scratch", "path": "/agent/more", "size_mib": 1, "mode": "0700", "uid": 1, "gid": 1})),
                              "%s: a workload mounts the agent volume exactly once, read-only at /agent, and nothing else under it" % program)

    def test_profile_whose_agent_section_differs_from_the_closed_set_fails(self):
        def agent(change):
            profile = copy.deepcopy(PROFILE)
            change(profile["agent"])
            return definitions.profile_errors(profile)
        self.assertEqual(agent(lambda a: None), [])
        self.assertEqual(PROFILE["agent"]["status"], "provisional")
        self.assertEqual({k: v for k, v in PROFILE["agent"]["install"].items() if k != "limits"}, definitions.AGENT_INSTALL)
        self.assertEqual(PROFILE["agent"]["install"]["limits"], {"cpu_millis": 100, "memory_mib": 32, "pids": 16})
        self.assert_error(agent(lambda a: a.update(status="approved")), "agent: the section is marked provisional")
        self.assert_error(agent(lambda a: a.update(image="postfix")), "agent: the image is the lock entry agent and no other")
        self.assert_error(agent(lambda a: a.update(image="mail-engine-a-registry:5000/agent")), "agent: the image is the lock entry agent and no other")
        for port in (2611, 25, "2610", True, [2610, 2611]):
            self.assert_error(agent(lambda a: a.update(port=port)), "agent: the agent listens on port 2610 and no other")
        self.assert_error(agent(lambda a: a.update(ports=[2610, 9090])), "agent: the section holds exactly")
        self.assert_error(agent(lambda a: a.update(sidecar={})), "agent: the section holds exactly")
        self.assert_error(agent(lambda a: a.pop("openings")), "agent: the section holds exactly")
        # The install step.
        user = "agent: the install step runs as user 65532, group 65532, never as root or another user"
        for change in ({"user": 0}, {"group": 0}, {"user": 0, "group": 0}, {"user": 1000}, {"user": "65532"}, {"group": 995}):
            self.assert_error(agent(lambda a: a["install"].update(change)), user)
        command = "agent: the install step runs /fp-mail-engine-agent install /agent and nothing else"
        for value in (["/fp-mail-engine-agent", "install", "/"], ["/fp-mail-engine-agent", "run", "postfix"], ["sh", "-c", "/fp-mail-engine-agent install /agent"],
                      ["/fp-mail-engine-agent", "install", "/agent", "/revision"], []):
            self.assert_error(agent(lambda a: a["install"].update(command=value)), command)
        volume = "agent: the install step mounts the volume agent at /agent for writing, of 16 MiB, and no other volume"
        for change in ({"name": "postfix-revision"}, {"path": "/revision"}, {"read_only": True}, {"size_mib": 1024}, {"host_path": "/usr/local/bin"}):
            self.assert_error(agent(lambda a: a["install"]["volume"].update(change)), volume)
        self.assert_error(agent(lambda a: a["install"].update(volume=[PROFILE["agent"]["install"]["volume"]] * 2)), volume)
        self.assert_error(agent(lambda a: a["install"].update(volumes=["postfix-tls"])), "agent: install holds exactly")
        self.assert_error(agent(lambda a: a["install"].update(capabilities_added=["CHOWN"])), "agent: install holds exactly")
        self.assert_error(agent(lambda a: a["install"].update(network="engine")), "agent: the install step has no network")
        self.assert_error(agent(lambda a: a["install"].pop("network")), "agent: install holds exactly")
        for limits in ({"cpu_millis": 100, "memory_mib": 32}, {"cpu_millis": 0, "memory_mib": 32, "pids": 16}, {"cpu_millis": 100, "memory_mib": 65536, "pids": 16},
                       {"cpu_millis": 100, "memory_mib": 32, "pids": 4096}):
            self.assert_error(agent(lambda a: a["install"].update(limits=limits)), "agent: install limits holds a positive cpu_millis, memory_mib and pids of at most")
        # The openings: exactly the set this check knows, each with what it is and why.
        self.assertEqual([o["id"] for o in PROFILE["agent"]["openings"]], list(definitions.AGENT_OPENINGS))
        self.assertEqual(definitions.AGENT_OPENINGS, ("agent-volume", "agent-first-process", "revision-writable", "agent-secret", "agent-listener"))
        message = "agent: the openings are not exactly agent-volume, agent-first-process, revision-writable, agent-secret, agent-listener"
        self.assert_error(agent(lambda a: a["openings"].append({"id": "agent-shell", "what": "x", "why": "x"})), message)
        self.assert_error(agent(lambda a: a["openings"].append({"id": "agent-published-port", "what": "x", "why": "x"})), message)
        self.assert_error(agent(lambda a: a["openings"].append(dict(a["openings"][0]))), message)
        for at in range(len(definitions.AGENT_OPENINGS)):
            self.assert_error(agent(lambda a: a["openings"].pop(at)), message)
        self.assert_error(agent(lambda a: a["openings"][0].pop("why")), "agent: an opening holds an id, what it is and why it is needed")
        self.assert_error(agent(lambda a: a["openings"][4].update(service="ClusterIP")), "agent: an opening holds an id, what it is and why it is needed")
        profile = copy.deepcopy(PROFILE)
        profile.pop("agent")
        self.assert_error(definitions.profile_errors(profile), "wrong schema or top-level keys")
        # And no definition passes against such a profile.
        profile = copy.deepcopy(PROFILE)
        profile["agent"]["install"]["user"] = 0
        self.assert_error(definitions.compose_errors(definitions.compose(profile, REFERENCES), profile), "the profile itself fails")
        self.assert_error(definitions.manifest_errors(definitions.manifests(profile, REFERENCES), profile), "the profile itself fails")

    def test_profile_whose_control_list_differs_from_the_agents_listeners_fails(self):
        def control(change):
            profile = copy.deepcopy(PROFILE)
            change(profile["network"])
            return definitions.profile_errors(profile)
        self.assertEqual([(c["to"], c["port"]) for c in PROFILE["network"]["control"]], [("postfix", 2610), ("dovecot", 2610), ("rspamd", 2610)])
        message = "the control list is not exactly the agent's listener on port 2610 of postfix, dovecot, rspamd"
        self.assert_error(control(lambda n: n["control"].append({"to": "postfix", "port": 2611, "what": "x"})), message)
        self.assert_error(control(lambda n: n["control"].append({"to": "mail", "port": 2610, "what": "x"})), message)
        self.assert_error(control(lambda n: n["control"][0].update(port=22)), message)
        self.assert_error(control(lambda n: n["control"][0].update(port="2610")), message)
        self.assert_error(control(lambda n: n["control"][1].update(to="postfix")), message)
        self.assert_error(control(lambda n: n["control"].pop()), message)
        self.assert_error(control(lambda n: n.update(control=[])), message)
        self.assert_error(control(lambda n: n["control"][0].update(**{"from": "mail"})), "a control entry holds to, a port and what it carries")
        self.assert_error(control(lambda n: n["control"][0].pop("what")), "a control entry holds to, a port and what it carries")
        self.assert_error(control(lambda n: n.pop("control")), "network holds a statement, the links between the workloads and the control list")
        # The agent's port is not a link: a profile that lists it as one is refused, so no policy and no Service is generated for it.
        self.assert_error(control(lambda n: n["links"].append({"from": "postfix", "to": "dovecot", "port": 2610, "what": "x"})), "the links between the workloads are not exactly")

    def test_the_profile_agrees_with_the_agent_source(self):
        # The agent's constants, read from its source, as the renderer's are below: what the profile says the agent
        # starts is what the agent is compiled to start, and the port, the paths and the binary's name are its own.
        import re
        source = (ROOT / "src/engine/a/agent/main.rs").read_text()
        for program in definitions.PROGRAMS:
            found = re.search(r"^const START_%s: &\[&str\] = &\[([^\]]*)\];$" % program.upper(), source, re.M)
            self.assertIsNotNone(found, program)
            self.assertEqual(PROFILE["workloads"][program]["program"], images.parse_json("[%s]" % found.group(1)), program)
        constant = lambda name: re.search(r'^const %s: &str = "([^"]+)";$' % name, source, re.M).group(1)
        self.assertEqual(constant("NAME"), images.AGENT_BINARY)
        self.assertEqual(constant("SECRET"), definitions.AGENT_SECRET)
        self.assertEqual(constant("REVISION"), "/revision")
        self.assertIn('["install", directory] => install(directory)', source)
        self.assertIn('["run", name] =>', source)
        wire = (ROOT / "src/engine/a/wire.rs").read_text()
        self.assertIn("pub const PORT: u16 = 2610;", wire)
        port = int(re.search(r"^pub const PORT: u16 = ([0-9_]+);$", wire, re.M).group(1).replace("_", ""))
        self.assertEqual((PROFILE["agent"]["port"], definitions.AGENT_PORT), (port, port))
        self.assertEqual({c["port"] for c in PROFILE["network"]["control"]}, {port})
        self.assertEqual(images.parse_json(re.search(r'^pub const PROGRAMS: \[&str; 3\] = (\[[^\]]*\]);$', wire, re.M).group(1)), list(definitions.PROGRAMS))
        for program in definitions.PROGRAMS:
            self.assertEqual([m["path"] for m in PROFILE["workloads"][program]["mounts"] if m.get("name") == program + "-agent"], [constant("SECRET")])
            self.assertEqual(PROFILE["workloads"][program]["command"][0], "%s/%s" % (definitions.AGENT_DIRECTORY, constant("NAME")))
        # The stage that builds the agent image: the binary at the path the install step runs, the empty directory
        # the Compose volume takes its owner from, and the user of the install step.
        stage = (ROOT / "Dockerfile").read_text().split(images.AGENT_STAGE + "\n")[1].split("\nFROM ")[0]
        install = PROFILE["agent"]["install"]
        self.assertIn(" %s\n" % install["command"][0], stage)
        self.assertIn("--chown=%d:%d /agent /agent\n" % (install["user"], install["group"]), stage)
        self.assertIn("USER %d:%d\n" % (install["user"], install["group"]), stage)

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
        secret = lambda program: [m["path"] for m in PROFILE["workloads"][program]["mounts"] if m["kind"] == "secret" and m["name"] != program + "-agent"]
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

    def test_a_part_of_another_kind_is_an_error_and_not_a_crash(self):
        # Review of pull request 40: a list where a mapping belongs lost the report.
        for part, fragment in (("networks", "the only network must be"), ("volumes", "the volumes must be exactly")):
            for malformed in (["engine"], [{"engine": {}}], "engine", 5, True, None, [], {"engine": ["internal"]}):
                def change(document):
                    document[part] = malformed
                self.assert_error(self.errors(change), fragment)
        for malformed in (5, "KILL", {"KILL": None}, [5, "KILL"], [["KILL"]]):
            self.service("postfix", "adds the capabilities", cap_add=malformed)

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
                           ("extra_hosts", ["a:1.1.1.1"]), ("command", ["sh"]), ("ports", ["2610:2610"]), ("expose", ["2610"])):
            self.service("rspamd", "holds " + key, **{key: value})
            if key != "network_mode":
                self.service("agent", "Compose service agent: holds " + key, **{key: value})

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
        self.assertEqual([(v["source"], v["target"], v["read_only"]) for v in volumes],
                         [("dovecot-mail", "/srv/vmail", False), ("dovecot-revision", "/revision", False), ("dovecot-tls", "/secrets/tls", True),
                          ("dovecot-agent", "/secrets/agent", True), ("agent", "/agent", True)])
        message = "Compose service dovecot: the mounts are not exactly the named volumes"
        socket = {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}
        self.service("dovecot", message, volumes=volumes + [socket])
        self.service("dovecot", message, volumes=["/srv/mail:/srv/vmail"])
        self.service("dovecot", message, volumes=volumes[:2])
        self.service("dovecot", message, volumes=volumes + [{"type": "volume", "source": "rspamd-dkim", "target": "/secrets/dkim", "read_only": True}])

        def changed(at, **change):
            found = copy.deepcopy(volumes)
            found[at].update(change)
            return found
        # Either secret mounted for writing, at another path, from a host path, or another workload's.
        for at in (2, 3):
            self.service("dovecot", message, volumes=changed(at, read_only=False))
            self.service("dovecot", message, volumes=changed(at, target="/secrets/other"))
            self.service("dovecot", message, volumes=changed(at, type="bind", source="/srv/keys"))
            self.service("dovecot", message, volumes=changed(at, source="postfix-agent"))
            self.service("dovecot", message, volumes=volumes[:at] + volumes[at + 1:])
        # A third secret.
        self.service("dovecot", message, volumes=volumes + [{"type": "volume", "source": "dovecot-more", "target": "/secrets/more", "read_only": True}])
        # The agent volume mounted for writing in a workload, missing, elsewhere, or from a host path.
        self.service("dovecot", message, volumes=changed(4, read_only=False))
        self.service("dovecot", message, volumes=volumes[:4])
        self.service("dovecot", message, volumes=changed(4, target="/usr/local/bin"))
        self.service("dovecot", message, volumes=changed(4, type="bind", source="/usr/local/bin"))
        # The revision volume of another program.
        self.service("dovecot", message, volumes=changed(1, source="postfix-revision"))

        def host(document):
            document["volumes"]["dovecot-mail"] = {"driver_opts": {"type": "none", "o": "bind", "device": "/srv"}}
        self.assert_error(self.errors(host), "each a plain named volume")

        def agent(document):
            document["volumes"]["agent"] = {"external": True}
        self.assert_error(self.errors(agent), "each a plain named volume")

        def more(document):
            document["volumes"]["postfix-control"] = {}
        self.assert_error(self.errors(more), "the volumes must be exactly")
        self.assertEqual(sorted(definitions.compose(PROFILE, REFERENCES)["volumes"]),
                         ["agent", "dovecot-agent", "dovecot-mail", "dovecot-revision", "dovecot-tls", "postfix-agent", "postfix-queue",
                          "postfix-revision", "postfix-tls", "rspamd-agent", "rspamd-dkim", "rspamd-revision"])

    def test_install_step_is_the_agent_image_copying_itself_and_nothing_more(self):
        service = definitions.compose(PROFILE, REFERENCES)["services"]["agent"]
        self.assertEqual(service, {
            "profiles": ["engine-a"], "image": REFERENCES["agent"], "entrypoint": ["/fp-mail-engine-agent", "install", "/agent"], "user": "65532:65532",
            "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "network_mode": "none", "mem_limit": "32m", "cpus": 0.1,
            "pids_limit": 16, "volumes": [{"type": "volume", "source": "agent", "target": "/agent", "read_only": False}], "restart": "no"})
        command = "Compose service agent: the command is not the one in the profile: the entrypoint is the agent's install step"
        self.service("agent", command, entrypoint=["/fp-mail-engine-agent", "run", "postfix"])
        self.service("agent", command, entrypoint=["sh", "-c", "/fp-mail-engine-agent install /agent"])
        self.service("agent", command, entrypoint=["/fp-mail-engine-agent", "install", "/revision"])
        self.service("agent", command, entrypoint=None)
        self.service("agent", command, command=["install", "/agent"])
        self.service("agent", "Compose service agent: runs as user '0:0', the profile says 65532:65532", user="0:0")
        self.service("agent", "Compose service agent: runs as user 'root'", user="root")
        self.service("agent", "Compose service agent: runs as user '1000:1000'", user="1000:1000")
        self.service("agent", "Compose service agent: runs as user None", user=None)
        self.service("agent", "Compose service agent: holds cap_add", cap_add=["DAC_OVERRIDE"])
        self.service("agent", "Compose service agent: adds the capabilities ['DAC_OVERRIDE'], the profile allows []", cap_add=["DAC_OVERRIDE"])
        self.service("agent", "Compose service agent: does not drop every capability", cap_drop=None)
        self.service("agent", "Compose service agent: security_opt is not exactly", security_opt=None)
        self.service("agent", "Compose service agent: holds privileged", privileged=True)
        self.service("agent", "Compose service agent: the root file system is not read-only", read_only=False)
        network = "Compose service agent: has a network: the install step has none"
        self.service("agent", network, network_mode=None)
        self.service("agent", network, network_mode="host")
        self.service("agent", network, network_mode="bridge")
        self.service("agent", network, network_mode="service:postfix")
        self.service("agent", network, networks=["engine"])
        self.service("agent", "Compose service agent: holds networks", networks=["engine"])
        mounts = "Compose service agent: the mounts are not exactly the agent volume, for writing at /agent"
        volume = service["volumes"][0]
        self.service("agent", mounts, volumes=[volume, {"type": "volume", "source": "postfix-revision", "target": "/revision", "read_only": False}])
        self.service("agent", mounts, volumes=[volume, {"type": "volume", "source": "postfix-agent", "target": "/secrets/agent", "read_only": True}])
        self.service("agent", mounts, volumes=[dict(volume, source="postfix-queue")])
        self.service("agent", mounts, volumes=[dict(volume, target="/")])
        self.service("agent", mounts, volumes=[{"type": "bind", "source": "/usr/local/bin", "target": "/agent"}])
        self.service("agent", mounts, volumes=[volume, {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}])
        self.service("agent", mounts, volumes=None)
        self.service("agent", "Compose service agent: holds tmpfs", tmpfs=["/tmp"])
        self.service("agent", "Compose service agent: holds depends_on", depends_on={"postfix": {"condition": "service_started"}})
        self.service("agent", "Compose service agent: restart is not no", restart="always")
        self.service("agent", "Compose service agent: the limits are", mem_limit=None)
        self.service("agent", "Compose service agent: the limits are", pids_limit=4096)
        self.service("agent", "Compose service agent: is not in the profile engine-a alone, so it could start with no engine selected", profiles=None)

    def test_workload_starts_only_after_the_install_step_and_as_the_agent(self):
        for program in definitions.PROGRAMS:
            service = definitions.compose(PROFILE, REFERENCES)["services"][program]
            self.assertEqual(service["entrypoint"], ["/agent/fp-mail-engine-agent", "run", program])
            self.assertNotIn("command", service)
            self.assertEqual(service["depends_on"], {"agent": {"condition": "service_completed_successfully"}})
            command = "Compose service %s: the command is not the one in the profile: the entrypoint is the agent, which starts the program" % program
            self.service(program, command, entrypoint=PROFILE["workloads"][program]["program"])
            self.service(program, command, entrypoint=["sh"])
            self.service(program, command, entrypoint=None)
            self.service(program, command, entrypoint=["/agent/fp-mail-engine-agent", "run", program, "x"])
            self.service(program, command, command=PROFILE["workloads"][program]["program"])
            self.service(program, command, command=["run", program])
            waits = "Compose service %s: does not wait for the install step alone to end well" % program
            self.service(program, waits, depends_on=None)
            self.service(program, waits, depends_on={"agent": {"condition": "service_started"}})
            self.service(program, waits, depends_on={"agent": {"condition": "service_completed_successfully", "required": False}})
            self.service(program, waits, depends_on={"agent": {"condition": "service_completed_successfully"}, "other": {"condition": "service_started"}})
            self.service(program, waits, depends_on=["agent"])

    def test_missing_or_changed_limit_fails(self):
        for key in ("mem_limit", "cpus", "pids_limit"):
            self.service("rspamd", "the limits are", **{key: None})
        self.service("rspamd", "the limits are", mem_limit="64g")
        self.service("rspamd", "the limits are", pids_limit=-1)

    def test_service_that_starts_with_no_engine_selected_fails(self):
        self.service("postfix", "could start with no engine selected", profiles=None)
        self.service("postfix", "could start with no engine selected", profiles=["engine-a", "default"])

    def test_another_service_or_top_level_key_fails(self):
        # A fifth service, whatever it is; a second install step; a workload or the install step left out.
        for name, of in (("sidecar", "rspamd"), ("agent-2", "agent"), ("shell", "agent"), ("mail", "postfix")):
            def fifth(document):
                document["services"][name] = dict(document["services"][of])
            self.assert_error(self.errors(fifth), "the Compose services must be exactly postfix, dovecot, rspamd, and agent, the install step of the agent")
        for name in ("agent", "rspamd"):
            def without(document):
                del document["services"][name]
            self.assert_error(self.errors(without), "the Compose services must be exactly")
        self.assertEqual(sorted(definitions.compose(PROFILE, REFERENCES)["services"]), ["agent", "dovecot", "postfix", "rspamd"])

        def include(document):
            document["include"] = ["other.yaml"]
        self.assert_error(self.errors(include), "holds something other than name")

    def test_variable_in_the_written_file_fails(self):
        def variable(document):
            document["services"]["dovecot"]["image"] = "docker.io/dovecot/dovecot@$DOVECOT_DIGEST"
        self.assert_error(self.errors(variable), "a variable could change the definition from outside")

    def test_another_command_or_memory_file_system_fails(self):
        self.service("rspamd", "the command is not the one in the profile", entrypoint=["/usr/bin/rspamd", "-f"])
        self.service("rspamd", "the command is not the one in the profile", command=["/usr/bin/rspamd", "-f"])
        self.service("rspamd", "the memory file systems are not those in the profile", tmpfs=["/tmp:exec,size=8g"])


def as_rendered(document):
    """The shape docker compose config --format json gives the same definition."""
    for service in document["services"].values():
        if "networks" in service:
            service["networks"] = {name: None for name in service["networks"]}
        if "depends_on" in service:
            service["depends_on"] = {name: dict(wait, required=True) for name, wait in service["depends_on"].items()}
        service["mem_limit"] = str(definitions.megabytes(service["mem_limit"]) * 1048576)
        service["command"] = None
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
        mounts = self.pod_of(definitions.manifests(PROFILE, REFERENCES), "dovecot")["containers"][0]["volumeMounts"]
        self.assertEqual([(m["name"], m["mountPath"], m["readOnly"]) for m in mounts[:5]],
                         [("dovecot-mail", "/srv/vmail", False), ("dovecot-revision", "/revision", False), ("dovecot-tls", "/secrets/tls", True),
                          ("dovecot-agent", "/secrets/agent", True), ("agent", "/agent", True)])
        self.workload("dovecot", "a host path", lambda pod: pod["containers"][0]["volumeMounts"][2].update(readOnly=False))
        self.workload("dovecot", "a host path", lambda pod: pod["containers"][0]["volumeMounts"][1].update(name="dovecot-mail"))

    def test_operator_secret_is_a_named_read_only_secret_and_nothing_else(self):
        for program, name in (("postfix", "postfix-tls"), ("dovecot", "dovecot-tls"), ("rspamd", "rspamd-dkim")):
            pod = next(d for d in definitions.manifests(PROFILE, REFERENCES) if (d["kind"], d["metadata"]["name"]) == ("StatefulSet", "mail-engine-a-" + program))["spec"]["template"]["spec"]
            secrets = [v for v in pod["volumes"] if "secret" in v]
            # Exactly two Secrets: the program's keys, and its agent's.
            self.assertEqual(secrets, [{"name": name, "secret": {"secretName": "mail-engine-a-" + name, "defaultMode": 0o440}},
                                       {"name": program + "-agent", "secret": {"secretName": "mail-engine-a-%s-agent" % program, "defaultMode": 0o440}}])
            self.assertIn({"name": name, "mountPath": "/secrets/" + name.split("-")[1], "readOnly": True}, pod["containers"][0]["volumeMounts"])
            self.assertIn({"name": program + "-agent", "mountPath": "/secrets/agent", "readOnly": True}, pod["containers"][0]["volumeMounts"])
            message = "another secret, a projected or another volume is refused"
            for which, secret in enumerate((name, program + "-agent")):
                def volume(pod, change):
                    change([v for v in pod["volumes"] if "secret" in v][which])

                def mount(pod):
                    return next(m for m in pod["containers"][0]["volumeMounts"] if m["name"] == secret)
                self.workload(program, message, lambda pod: volume(pod, lambda v: v["secret"].update(secretName="mail-engine-a-other")))
                self.workload(program, message, lambda pod: volume(pod, lambda v: v["secret"].update(defaultMode=0o444)))
                self.workload(program, message, lambda pod: volume(pod, lambda v: v["secret"].update(optional=True)))
                self.workload(program, message, lambda pod: volume(pod, lambda v: (v.pop("secret"), v.update(hostPath={"path": "/srv/keys"}))))
                self.workload(program, message, lambda pod: mount(pod).update(readOnly=False))
                self.workload(program, message, lambda pod: mount(pod).update(mountPath="/secrets/other"))
                self.workload(program, message, lambda pod: pod["containers"][0]["volumeMounts"].remove(mount(pod)))
            # A third secret, with or without a mount.
            self.workload(program, message, lambda pod: pod["volumes"].append({"name": "more", "secret": {"secretName": "mail-engine-a-postfix-tls"}}))
            self.workload(program, message, lambda pod: pod["containers"][0]["volumeMounts"].append({"name": program + "-agent", "mountPath": "/secrets/more", "readOnly": True}))
            self.workload(program, message, lambda pod: pod["volumes"].append({"name": "token", "projected": {"sources": []}}))

    def test_agent_volume_is_an_empty_directory_the_workload_cannot_write(self):
        message = "which the workload mounts read-only"
        for program in definitions.PROGRAMS:
            pod = self.pod_of(definitions.manifests(PROFILE, REFERENCES), program)
            self.assertIn({"name": "agent", "emptyDir": {"sizeLimit": "16Mi"}}, pod["volumes"])
            self.assertIn({"name": "agent", "mountPath": "/agent", "readOnly": True}, pod["containers"][0]["volumeMounts"])
            self.assertEqual(pod["containers"][0]["command"], ["/agent/fp-mail-engine-agent", "run", program])

            def mount(pod):
                return next(m for m in pod["containers"][0]["volumeMounts"] if m["name"] == "agent")

            def volume(pod):
                return next(v for v in pod["volumes"] if v["name"] == "agent")
            self.workload(program, message, lambda pod: mount(pod).update(readOnly=False))
            self.workload(program, message, lambda pod: mount(pod).pop("readOnly"))
            self.workload(program, message, lambda pod: mount(pod).update(mountPath="/usr/local/bin"))
            self.workload(program, message, lambda pod: pod["containers"][0]["volumeMounts"].remove(mount(pod)))
            self.workload(program, message, lambda pod: pod["volumes"].remove(volume(pod)))
            self.workload(program, message, lambda pod: (volume(pod).pop("emptyDir"), volume(pod).update(hostPath={"path": "/usr/local/bin"})))
            self.workload(program, message, lambda pod: (volume(pod).pop("emptyDir"), volume(pod).update(persistentVolumeClaim={"claimName": "mail-engine-a-agent"})))
            self.workload(program, message, lambda pod: volume(pod)["emptyDir"].update(sizeLimit="16Gi"))
            self.workload(program, message, lambda pod: volume(pod)["emptyDir"].update(medium="Memory"))
            # Another command for the workload than the agent's.
            command = "the container name or command is not the one in the profile"
            self.workload(program, command, lambda pod: pod["containers"][0].update(command=PROFILE["workloads"][program]["program"]))
            self.workload(program, command, lambda pod: pod["containers"][0].update(command=["sh", "-c", "/agent/fp-mail-engine-agent run " + program]))
            self.workload(program, command, lambda pod: pod["containers"][0].pop("command"))
            self.workload(program, "container: holds args", lambda pod: pod["containers"][0].update(args=["--shell"]))
            # The revision claim is mounted for writing, as the profile says, and is the workload's own.
            self.assertIn({"name": program + "-revision", "persistentVolumeClaim": {"claimName": "mail-engine-a-%s-revision" % program, "readOnly": False}}, pod["volumes"])
            self.assertIn({"name": program + "-revision", "mountPath": "/revision", "readOnly": False}, pod["containers"][0]["volumeMounts"])
            self.workload(program, "the volumes and mounts are not exactly", lambda pod: next(v for v in pod["volumes"] if v["name"] == program + "-revision")["persistentVolumeClaim"].update(claimName="mail-engine-a-other-revision"))

    def test_install_step_is_one_init_container_with_the_strict_context(self):
        step = self.pod_of(definitions.manifests(PROFILE, REFERENCES), "postfix")["initContainers"]
        self.assertEqual(step, [{
            "name": "agent", "image": REFERENCES["agent"], "command": ["/fp-mail-engine-agent", "install", "/agent"],
            "securityContext": {"runAsUser": 65532, "runAsGroup": 65532, "runAsNonRoot": True, "allowPrivilegeEscalation": False, "privileged": False,
                                "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
            "resources": {"limits": {"cpu": "100m", "memory": "32Mi"}, "requests": {"cpu": "100m", "memory": "32Mi"}},
            "volumeMounts": [{"name": "agent", "mountPath": "/agent", "readOnly": False}]}])
        for program in definitions.PROGRAMS:
            self.assertEqual(self.pod_of(definitions.manifests(PROFILE, REFERENCES), program)["initContainers"], step)
            where = "StatefulSet mail-engine-a-%s install step: " % program

            def install(fragment, change):
                self.workload(program, where + fragment, lambda pod: change(pod["initContainers"][0]))
            one = "StatefulSet mail-engine-a-%s: the pod must hold exactly one init container, the install step of the agent" % program
            self.workload(program, one, lambda pod: pod["initContainers"].append(dict(pod["initContainers"][0], name="agent-2")))
            self.workload(program, one, lambda pod: pod["initContainers"].append({"name": "shell", "image": "x", "command": ["sh"]}))
            self.workload(program, one, lambda pod: pod.update(initContainers=[]))
            self.workload(program, one, lambda pod: pod.pop("initContainers"))
            command = "the name or command is not the one in the profile: it runs /fp-mail-engine-agent install /agent and nothing else"
            install(command, lambda step: step.update(command=["/fp-mail-engine-agent", "run", program]))
            install(command, lambda step: step.update(command=["sh", "-c", "/fp-mail-engine-agent install /agent"]))
            install(command, lambda step: step.update(command=["/fp-mail-engine-agent", "install", "/revision"]))
            install(command, lambda step: step.pop("command"))
            install(command, lambda step: step.update(args=["install", "/revision"]))
            install(command, lambda step: step.update(name="setup"))
            user = "runs as user %r, group %r, runAsNonRoot %r, the profile says 65532, 65532 and never root"
            install(user % (0, 65532, True), lambda step: step["securityContext"].update(runAsUser=0))
            install(user % (65532, 0, True), lambda step: step["securityContext"].update(runAsGroup=0))
            install(user % (1000, 65532, True), lambda step: step["securityContext"].update(runAsUser=1000))
            install(user % (None, 65532, True), lambda step: step["securityContext"].pop("runAsUser"))
            install(user % (65532, 65532, False), lambda step: step["securityContext"].update(runAsNonRoot=False))
            install(user % (65532, 65532, None), lambda step: step["securityContext"].pop("runAsNonRoot"))
            capability = "does not drop every capability, or adds one: the install step has none"
            install(capability, lambda step: step["securityContext"]["capabilities"].update(add=["DAC_OVERRIDE"]))
            install(capability, lambda step: step["securityContext"]["capabilities"].update(add=[]))
            install(capability, lambda step: step["securityContext"]["capabilities"].update(drop=["NET_RAW"]))
            install(capability, lambda step: step["securityContext"].pop("capabilities"))
            install("has no securityContext", lambda step: step.pop("securityContext"))
            install("has no securityContext", lambda step: step.update(securityContext=None))
            install("may gain privilege or is privileged", lambda step: step["securityContext"].update(privileged=True))
            install("may gain privilege or is privileged", lambda step: step["securityContext"].update(allowPrivilegeEscalation=True))
            install("may gain privilege or is privileged", lambda step: step["securityContext"].pop("allowPrivilegeEscalation"))
            install("the root file system is not read-only", lambda step: step["securityContext"].update(readOnlyRootFilesystem=False))
            self.workload(program, "install step securityContext: holds seLinuxOptions", lambda pod: pod["initContainers"][0]["securityContext"].update(seLinuxOptions={"type": "spc_t"}))
            install("has no securityContext", lambda step: step.update(securityContext=[]))
            mounts = "the mounts are not exactly the agent volume, for writing at /agent"
            install(mounts, lambda step: step["volumeMounts"].append({"name": program + "-revision", "mountPath": "/revision", "readOnly": False}))
            install(mounts, lambda step: step["volumeMounts"].append({"name": program + "-agent", "mountPath": "/secrets/agent", "readOnly": True}))
            install(mounts, lambda step: step["volumeMounts"][0].update(name=program + "-revision"))
            install(mounts, lambda step: step["volumeMounts"][0].update(mountPath="/"))
            install(mounts, lambda step: step["volumeMounts"][0].update(subPath="x"))
            install(mounts, lambda step: step.pop("volumeMounts"))
            install("the limits and requests are", lambda step: step.pop("resources"))
            install("the limits and requests are", lambda step: step["resources"]["limits"].update(memory="64Gi"))
            for key, value in (("ports", [{"containerPort": 2610, "hostPort": 2610}]), ("env", [{"name": "X", "value": "y"}]), ("envFrom", []),
                               ("restartPolicy", "Always"), ("lifecycle", {}), ("volumeDevices", [])):
                install("holds " + key, lambda step: step.update({key: value}))

    def test_agent_port_is_in_no_service_no_policy_and_no_container(self):
        generated = definitions.manifests(PROFILE, REFERENCES)
        for doc in generated:
            if doc["kind"] in ("Service", "NetworkPolicy"):
                self.assertNotIn("2610", images.json.dumps(doc), doc["metadata"]["name"])
            else:
                self.assertNotIn("ports", images.json.dumps(doc["spec"]["template"]["spec"]))
        self.assertNotIn("2610", images.json.dumps(definitions.compose(PROFILE, REFERENCES)))
        self.assertNotIn("ports", images.json.dumps(definitions.compose(PROFILE, REFERENCES)))
        self.assertNotIn("2610", images.json.dumps(definitions.values_schema()))
        port = {"name": "agent", "protocol": "TCP", "port": 2610, "targetPort": 2610}

        def changed(kind, name, change):
            def apply(docs):
                change(next(d for d in docs if (d["kind"], d["metadata"]["name"]) == (kind, name))["spec"])
            return self.errors(apply) + self.rendered(apply)

        def refused(kind, name, change):
            errors = changed(kind, name, change)
            opened = "%s %s: names the agent's port 2610: the chart opens it in no Service and no policy" % (kind, name)
            generic = "%s %s: is not the generated %s" % (kind, name, "policy" if kind == "NetworkPolicy" else "cluster-internal Service")
            self.assertEqual((len([e for e in errors if e.startswith(opened)]), len([e for e in errors if e.startswith(generic)])), (2, 2), errors)
        mail = {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "mail"}}}
        for program in definitions.PROGRAMS:
            name = "mail-engine-a-" + program
            refused("Service", name, lambda spec: spec.update(ports=spec.get("ports", []) + [port]))
            refused("Service", name, lambda spec: spec.update(type="NodePort", ports=[dict(port, nodePort=32610)]))
            refused("Service", name, lambda spec: spec.update(ports=[{"port": 443, "targetPort": 2610}]))
            refused("Service", name, lambda spec: spec.update(ports=[{"port": 443, "targetPort": "2610"}]))
            refused("NetworkPolicy", name, lambda spec: spec["ingress"].append({"from": [mail], "ports": [{"protocol": "TCP", "port": 2610}]}))
            refused("NetworkPolicy", name, lambda spec: spec["ingress"].append({"from": [{"namespaceSelector": {}}], "ports": [{"protocol": "TCP", "port": 2610}]}))
            refused("NetworkPolicy", name, lambda spec: spec["ingress"].append({"ports": [{"protocol": "TCP", "port": 2000, "endPort": 3000}]}))
            refused("NetworkPolicy", name, lambda spec: spec["egress"].append({"to": [mail], "ports": [{"protocol": "TCP", "port": 2610}]}))
            # Every port: no number to find, and still not the generated policy.
            errors = changed("NetworkPolicy", name, lambda spec: spec["ingress"].append({"from": [mail]}))
            self.assertEqual(len([e for e in errors if e.startswith("NetworkPolicy %s: is not the generated policy" % name)]), 2, errors)
            self.workload(program, "container: holds ports", lambda pod: pod["containers"][0].update(ports=[{"containerPort": 2610}]))
            self.workload(program, "container: holds ports", lambda pod: pod["containers"][0].update(ports=[{"containerPort": 2610, "hostPort": 2610}]))
        refused("NetworkPolicy", "mail-engine-a", lambda spec: spec.update(ingress=[{"ports": [{"protocol": "TCP", "port": 2610}]}]))
        refused("NetworkPolicy", "mail-engine-a-postfix", lambda spec: spec["egress"][0]["ports"].append({"protocol": "TCP", "port": 2610}))
        for extra in ({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "mail-engine-a-agent"}, "spec": {"selector": dict(definitions.PART_OF), "ports": [port]}},
                      {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "mail-engine-a-control"},
                       "spec": {"podSelector": {"matchLabels": dict(definitions.PART_OF)}, "policyTypes": ["Ingress"], "ingress": [{"ports": [{"port": 2610}]}]}}):
            self.assert_error(self.errors(lambda docs: docs.append(extra)), "%s %s is not one of the engine's objects" % (extra["kind"], extra["metadata"]["name"]))

    def test_another_container_fails(self):
        self.workload("rspamd", "exactly one init container", lambda pod: pod.update(initContainers=[{"name": "i", "image": "x"}] * 2))
        self.workload("rspamd", "install step: the name or command is not the one in the profile", lambda pod: pod.update(initContainers=[{"name": "i", "image": "x"}]))
        self.workload("rspamd", "exactly one container", lambda pod: pod["containers"].append(dict(pod["containers"][0], name="agent")))
        self.workload("rspamd", "pod: holds ephemeralContainers", lambda pod: pod.update(ephemeralContainers=[dict(pod["containers"][0], name="debug")]))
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
        self.assert_error(links(lambda n: n.update(dns=True)), "network holds a statement, the links")
        profile = copy.deepcopy(PROFILE)
        profile.pop("network")
        self.assert_error(definitions.profile_errors(profile), "wrong schema or top-level keys")
        # And the profile's ports are the renderer's.
        import re
        source = (ROOT / "src/engine/a/render/mod.rs").read_text()
        port = lambda name: int(re.search(r"pub const %s: u16 = ([0-9_]+);" % name, source).group(1).replace("_", ""))
        self.assertEqual([(link["to"], link["port"]) for link in PROFILE["network"]["links"]],
                         [("dovecot", port("DELIVERY")), ("dovecot", port("SIGN_IN")), ("rspamd", port("FILTER"))])


class Unselected(Case):
    """E-1 for these definitions: what the deployment tools print with no engine selected holds nothing."""
    def test_definition_without_a_selection_holds_nothing(self):
        self.assertEqual(definitions.unselected("--compose-json", '{"name": "mail-engine-a", "services": {}}'), [])
        for nothing in ("", "\n", "---\n", "# Source: mail-engine-a/templates/engine-a.yaml\n---\n"):
            self.assertEqual(definitions.unselected("--manifests", nothing), [])

    def test_everything_of_the_selected_definition_is_found(self):
        found = definitions.unselected("--compose-json", images.json.dumps(as_rendered(copy.deepcopy(definitions.compose(PROFILE, REFERENCES)))))
        for expected in ["Compose services %s" % name for name in ("agent", "dovecot", "postfix", "rspamd")] + [
                "Compose services postfix holds image", "Compose services postfix holds volumes", "Compose networks engine",
                "Compose volumes postfix-queue", "Compose volumes dovecot-mail", "Compose volumes agent"]:
            self.assertIn(expected, found)
        found = definitions.unselected("--manifests", "\n---\n".join(images.json.dumps(doc) for doc in definitions.manifests(PROFILE, REFERENCES)))
        for expected in ["StatefulSet mail-engine-a-%s" % program for program in definitions.PROGRAMS] + [
                "StatefulSet mail-engine-a-postfix holds containers", "StatefulSet mail-engine-a-postfix holds initContainers",
                "StatefulSet mail-engine-a-dovecot holds volumes", "Service mail-engine-a-dovecot holds ports", "NetworkPolicy mail-engine-a"]:
            self.assertIn(expected, found)

    def test_one_thing_is_enough(self):
        for document, expected in (({"name": "x", "services": {}, "volumes": {"queue": {}}}, "Compose volumes queue"),
                                   ({"name": "x", "services": {}, "networks": {"default": {}}}, "Compose networks default"),
                                   ({"name": "x", "services": {}, "secrets": {"key": {"file": "/k"}}}, "Compose secrets key"),
                                   ({"name": "x", "services": {"smtp": {"ports": [{"published": "25", "target": 25}]}}}, "Compose services smtp holds ports"),
                                   ({"name": "x", "services": {}, "include": ["other.yaml"]}, "the Compose definition holds include")):
            self.assertIn(expected, definitions.unselected("--compose-json", images.json.dumps(document)))
        for doc, expected in (({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "empty"}}, "ConfigMap empty"),
                              ({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "smtp"}, "spec": {"ports": [{"port": 25}]}}, "Service smtp holds ports"),
                              ({"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "mail"}}, "PersistentVolumeClaim mail")):
            self.assertIn(expected, definitions.unselected("--manifests", images.json.dumps(doc)))
        self.assertEqual(quiet(definitions.main, ["definitions.py", "unselected", str(ROOT), "--compose-file", "x"]), 2)


class Generated(Case):
    def tree(self, work, change=None):
        """A copy of the files this check reads, with one generated file changed."""
        for path in [images.LOCK, images.BASELINE, definitions.PROFILE, "prds/0093-engine-a-licence-review.md",
                     "tools/parity/postfix.Dockerfile", "tools/parity/postfix-debs.sha256"] + list(images.AGENT_SOURCES) + ["parity/engine-licences/%s.json" % p for p in images.PROGRAMS]:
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
        record = copy.deepcopy(RECORD)
        generated = definitions.generate(DATA, PROFILE, record)
        document = images.documents(generated["compose.yaml"], "compose")[0]
        self.assertEqual(document["services"]["postfix"]["image"], "mail-engine-a-registry:5000/postfix@sha256:" + "b" * 64)
        self.assertEqual(document["services"]["agent"]["image"], "mail-engine-a-registry:5000/agent@sha256:" + "c" * 64)
        self.assertEqual(images.admit(DATA, images.compose_images(document), record), [])
        self.assertEqual(definitions.compose_errors(document, PROFILE), [])
        # The chart: the agent image is the init container of each of the three pods, and nowhere else.
        with tempfile.TemporaryDirectory() as work:
            for path, content in generated.items():
                if path.startswith("chart/"):
                    target = pathlib.Path(work, path[6:])
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content)
            docs = images.chart_documents(work)
        found = images.manifest_images(docs)
        self.assertEqual(sorted((reference.split("@")[0].rsplit("/", 1)[1], role) for _, reference, role in found),
                         [("agent", "agent")] * 3 + [("dovecot", "program"), ("postfix", "program"), ("rspamd", "program")])
        self.assertEqual(images.admit(DATA, found, record, 3), [])
        self.assertEqual(definitions.manifest_errors(docs, PROFILE), [])
        # The same definitions without the record are refused, and so are the committed ones with it.
        self.assertTrue(images.admit(DATA, images.compose_images(document)))
        committed = images.documents(definitions.generate(DATA, PROFILE)["compose.yaml"], "compose")[0]
        self.assertTrue(images.admit(DATA, images.compose_images(committed), record))

        def swapped(a, b):
            """The definition with the images of two services exchanged, as the admission check reads it."""
            changed = copy.deepcopy(document)
            changed["services"][a]["image"], changed["services"][b]["image"] = document["services"][b]["image"], document["services"][a]["image"]
            return images.admit(DATA, images.compose_images(changed), record)
        for program in definitions.PROGRAMS:
            image = document["services"][program]["image"]
            errors = swapped("agent", program)
            self.assert_error(errors, "Compose service %s: the agent image is not a program image" % program)
            self.assert_error(errors, "Compose service agent: %s is the image of %s, not the agent image" % (image, program))
            pods = copy.deepcopy(docs)
            pod = self.pod(pods, program)
            pod["containers"][0]["image"], pod["initContainers"][0]["image"] = pod["initContainers"][0]["image"], pod["containers"][0]["image"]
            errors = images.admit(DATA, images.manifest_images(pods), record, 3)
            self.assert_error(errors, "StatefulSet mail-engine-a-%s containers: the agent image is not a program image" % program)
            self.assert_error(errors, "StatefulSet mail-engine-a-%s initContainers: %s is the image of %s, not the agent image" % (program, image, program))
            pods = copy.deepcopy(docs)
            del self.pod(pods, program)["initContainers"]
            self.assertIn("the definition holds the agent's install step with the agent image 2 times, not 3", images.admit(DATA, images.manifest_images(pods), record, 3))

    def pod(self, docs, program):
        return next(d for d in docs if (d["kind"], d["metadata"]["name"]) == ("StatefulSet", "mail-engine-a-" + program))["spec"]["template"]["spec"]

    def test_image_record_without_the_agent_generates_nothing(self):
        record = copy.deepcopy(RECORD)
        del record["images"]["agent"]
        with tempfile.TemporaryDirectory() as work:
            pathlib.Path(work, "record.json").write_text(images.json.dumps(record))
            self.assertEqual(quiet(definitions.main, ["definitions.py", "generate", str(ROOT), work + "/out", "--image-record", work + "/record.json"]), 1)
            self.assertFalse(pathlib.Path(work, "out").exists())
            pathlib.Path(work, "record.json").write_text(images.json.dumps(RECORD))
            self.assertEqual(quiet(definitions.main, ["definitions.py", "generate", str(ROOT), work + "/out", "--image-record", work + "/record.json"]), 0)
            self.assertIn("mail-engine-a-registry:5000/agent@sha256:" + "c" * 64, pathlib.Path(work, "out/compose.yaml").read_text())

    def test_every_definition_says_the_agent_part_is_provisional_and_test_only(self):
        generated = definitions.generate(DATA, PROFILE)
        self.assertIn("PROVISIONAL AND TEST-ONLY", definitions.REVISION_NOTE)
        self.assertIn(definitions.REVISION_NOTE, generated["compose.yaml"])
        self.assertEqual(generated["chart/" + images.CHART_TEMPLATE].count(definitions.REVISION_NOTE), 4)
        # Nothing generated still says that the agents are not written, or calls the revision a placeholder.
        for content in generated.values():
            self.assertNotIn("PLACEHOLDER", content)
            self.assertNotIn("not written", content)
        for program in definitions.PROGRAMS:
            command = PROFILE["workloads"][program]["program"]
            self.assertTrue(any(part.startswith("/revision/current/" + program) for part in command), command)
            self.assertNotIn("PLACEHOLDER", images.json.dumps(PROFILE["workloads"][program]))
        # The shipped definitions hold the reference that cannot be pulled for both test-built images.
        self.assertEqual(REFERENCES["agent"], "mail-engine-a.invalid/test-built/agent@" + images.NO_DIGEST)
        self.assertEqual(generated["compose.yaml"].count(REFERENCES["agent"]), 1)
        self.assertEqual(generated["chart/" + images.CHART_TEMPLATE].count(REFERENCES["agent"]), 3)


if __name__ == "__main__":
    unittest.main()
