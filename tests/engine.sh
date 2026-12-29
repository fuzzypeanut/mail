#!/usr/bin/env bash
# PRD 0093, Engine A first slice, piece 8a: the engine image lock, its admission check and the deployment definitions
# for Compose and Helm (E-3, E-34, and the image and hardening parts of E-26 and E-23). Everything runs in pinned
# containers; the host needs only Docker with Compose, and bash. Linux AMD64 only.
#
#   bash tests/engine.sh                the checks below, and the registry's answer for the two published images
#   bash tests/engine.sh --no-registry  skip the one step that needs the network after the tools are present
#
# Nothing is deployed: no engine workload, network or volume is created, and no image is built, pushed or pulled
# apart from the pinned Python and Helm tools. The definitions are only parsed, by this repository's checks and by
# "docker compose config", "helm lint" and "helm template". Since order step 8, 8c the definitions hold the Engine A
# agent: a fourth image of the lock, an install step, and the agent as the first process of each workload. Here that
# is only parsed too: the agent image is not built, and its record below is synthetic. Provisional and test-only.
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
helm_image=alpine/helm@sha256:a3b9d617c0c30a6c488cebb429c4ba83995a26dc2184599af5fd408a361b2e67
case ${1:-} in "" | --no-registry) ;; *) echo "usage: bash tests/engine.sh [--no-registry]" >&2; exit 2 ;; esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/generated"
user="$(id -u):$(id -g)"
tool() { # a tool of tools/engine with its arguments; the repository and the workspace are read-only
  docker run --rm -i --network none --user "$user" -v "$PWD:/mail:ro" -v "$work:/work:ro" "$python" python -I -B "/mail/tools/engine/$1" "${@:2}"
}
helm() { # chart directory, then helm arguments
  docker run --rm --network none --user "$user" -v "$1:/chart:ro" "$helm_image" "${@:2}"
}
compose() { # Compose files, each with -f; prints the merged definition with the engine selected
  docker compose "$@" --profile engine-a config --format json
}
refused() { # what is expected in the refusal, then a command that must fail and say it
  local expected=$1 output; shift
  if output=$("$@" 2>&1); then
    echo "$output" >&2; echo "FAIL not refused: expected \"$expected\"" >&2; exit 1
  fi
  grep -qF -- "$expected" <<<"$output" || { echo "$output" >&2; echo "FAIL refused for another reason than \"$expected\"" >&2; exit 1; }
}
nothing() { # a listing that must be empty apart from comments and document separators
  ! grep -vE '^(#.*|---|[[:space:]]*)$'
}
definitions=deploy/engine-a
# The chart with the engine selected: the operator gives a free cluster address for the store and for the filter, and
# the resolver the Mail settings name. Synthetic values; nothing is installed here.
chosen=(--set engine=a --set addresses.dovecot=10.43.24.24 --set addresses.rspamd=10.43.113.32 --set resolver=192.0.2.53)

# First, because the self-tests below read the same file and would all fail: the agent's build inputs are the recorded ones.
bash tools/engine-agent-inputs.sh --check || { echo "FAIL the files the engine's agent is built from could not be checked, or one has changed (a dependency or Mail's version counts): see above. After a change run bash tools/engine-agent-inputs.sh and commit parity/engine-images.json" >&2; exit 1; }
tool test_images.py
echo "PASS image lock self-tests: a tag, a digest or a repository that is not in the lock, a version that differs from the baseline, a changed source file of the agent, and the agent image anywhere but in the install step, are refused"
# E-24: the conformance harness against a target that is deliberately different. It listens on the loopback interface only.
docker run --rm --network none --user "$user" -v "$PWD:/mail:ro" "$python" python -I -B /mail/tests/engine/conformance/test_conformance.py
echo "PASS conformance harness self-test: a deliberately different second target fails the transcripts it differs in, an approved difference is reported with the decision it cites, and an approval without a decision, for something else, or for a difference that is not there is refused (PRD 0093 E-24)"
tool test_definitions.py
echo "PASS definition self-tests: every departure from the hardening profile, every opening for the agent beyond the closed set, and an image changed without the lock, are refused"

# E-34: the lock agrees with the baseline, the Postfix build inputs, the agent's source files and the licence inventory.
tool images.py verify /mail | tee "$work/lock.txt"
# E-34, and the hardening part of E-23: the shipped definitions are what the lock and the recorded profile generate.
tool definitions.py check /mail
# E-34: no file of the repository but the lock names an image of an engine program otherwise than the lock gives it,
# apart from the listed refusal cases (tools/engine/refusal-cases.json).
tool images.py sources /mail
# E-27: no file of the engine's tests, fixtures, examples and definitions names a mail domain outside .test.
tool test_names.py
tool names.py check /mail

# E-1: with no engine selected, neither definition holds a workload.
docker compose -f "$definitions/compose.yaml" config --services | nothing
helm "$PWD/$definitions/chart" lint /chart >/dev/null
helm "$PWD/$definitions/chart" template mail-engine-a /chart | nothing
echo "PASS with no engine selected the Compose file starts no service and the chart renders no object (E-1, for these definitions)"
# E-1, the whole definition as the deployment tool prints it, not only its list of services: with the default, with
# the chart's own values file, with an explicit "none" and with a Compose profile that is not the engine's, it holds
# no service or object, no container, no port, no volume, no network and no secret. The engine's is the only profile.
[ "$(docker compose -f "$definitions/compose.yaml" config --profiles)" = engine-a ] || { echo "FAIL the Compose file has another profile than engine-a" >&2; exit 1; }
for selection in "" "--profile none" "--profile engine-b" "--profile engine"; do
  # shellcheck disable=SC2086
  COMPOSE_PROFILES='' docker compose -f "$definitions/compose.yaml" $selection config --format json >"$work/none.json"
  tool definitions.py unselected /mail --compose-json /work/none.json >/dev/null
done
for selection in "" "-f /chart/values.yaml" "--set engine=none" "-f /chart/values.yaml --set addresses.dovecot=10.43.24.24 --set addresses.rspamd=10.43.113.32 --set resolver=192.0.2.53"; do
  # shellcheck disable=SC2086
  helm "$PWD/$definitions/chart" template mail-engine-a /chart $selection >"$work/none.yaml"
  tool definitions.py unselected /mail --manifests /work/none.yaml >/dev/null
done
echo "PASS with no engine selected the whole Compose definition and the whole rendered chart hold nothing: no service or object, no container, no port, no volume, no network, no secret; so with the chart's own values file, an explicit none, addresses given without a selection, and a Compose profile that is not engine-a (E-1, for these definitions)"

# The definitions as the deployment tools read them.
compose -f "$definitions/compose.yaml" >"$work/compose.json"
helm "$PWD/$definitions/chart" template mail-engine-a /chart "${chosen[@]}" >"$work/manifests.yaml"
tool definitions.py hardening /mail --compose-json /work/compose.json
tool definitions.py hardening /mail --manifests /work/manifests.yaml
# E-1: the same listing can fail. With the engine selected it finds the workloads, their volumes and the network.
refused "Compose services postfix holds volumes" tool definitions.py unselected /mail --compose-json /work/compose.json
refused "Compose networks engine" tool definitions.py unselected /mail --compose-json /work/compose.json
refused "StatefulSet mail-engine-a-postfix holds containers" tool definitions.py unselected /mail --manifests /work/manifests.yaml
refused "Service mail-engine-a-dovecot holds ports" tool definitions.py unselected /mail --manifests /work/manifests.yaml
# E-3: the shipped definitions cannot be deployed. Postfix and the agent are test-built, and they hold a reference
# for each that cannot be pulled.
for form in "--compose-file /mail/$definitions/compose.yaml" "--compose-json /work/compose.json" \
            "--chart /mail/$definitions/chart" "--manifests /work/manifests.yaml"; do
  # shellcheck disable=SC2086
  refused "postfix is test-built and this deployment has no image record" tool images.py admit /mail $form
  # shellcheck disable=SC2086
  refused "agent is test-built and this deployment has no image record" tool images.py admit /mail $form
done
echo "PASS the shipped definitions are refused for deployment: Postfix and the agent are test-built and the definitions hold a reference for each that cannot be pulled (E-3)"

# What a test run does once it has built Postfix and the agent and pushed them to a registry inside its test network.
# No image is built here: the record is synthetic, and shows only that admission then passes and what it still refuses.
built=sha256:$(printf 'synthetic image of tests/engine.sh' | sha256sum | cut -d' ' -f1)
agent_built=sha256:$(printf 'synthetic agent image of tests/engine.sh' | sha256sum | cut -d' ' -f1)
registry=mail-engine-a-registry:5000
tool images.py record /mail "postfix=$registry/postfix@$built" "agent=$registry/agent@$agent_built" >"$work/record.json"
refused "is not in a registry inside the test network" tool images.py record /mail "postfix=docker.io/fuzzypeanut/postfix@$built" "agent=$registry/agent@$agent_built"
refused "is not in a registry inside the test network" tool images.py record /mail "postfix=$registry/postfix@$built" "agent=ghcr.io/fuzzypeanut/agent@$agent_built"
refused "exactly the test-built entries of the lock" tool images.py record /mail "postfix=$registry/postfix@$built"
refused "gives the same image for two entries" tool images.py record /mail "postfix=$registry/postfix@$built" "agent=$registry/postfix@$built"
# A record without the agent, as a run made before there was one: nothing is generated from it.
sed '/"agent": {/,/}/d; s/^  },$/  }/' "$work/record.json" >"$work/old-record.json"
refused "must hold exactly the test-built entries of the lock: postfix, agent" tool definitions.py generate /mail /work/none --image-record /work/old-record.json
docker run --rm --network none --user "$user" -v "$PWD:/mail:ro" -v "$work:/work" "$python" \
  python -I -B /mail/tools/engine/definitions.py generate /mail /work/generated --image-record /work/record.json >/dev/null
admit() { tool images.py admit /mail --image-record /work/record.json "$@"; }
compose -f "$work/generated/compose.yaml" >"$work/compose.json"
helm "$work/generated/chart" template mail-engine-a /chart "${chosen[@]}" >"$work/manifests.yaml"
admit --compose-json /work/compose.json
admit --manifests /work/manifests.yaml
tool definitions.py hardening /mail --compose-json /work/compose.json
tool definitions.py hardening /mail --manifests /work/manifests.yaml

# E-3: a Postfix image built from another base image, with a changed package or by a changed build file, an agent
# built from a changed source file, and an image recorded against another lock. Each is a record of a run that built
# from other inputs than the lock pins: the definitions are the admitted ones, and the record alone is refused, by
# admission on what Compose and Helm print and by the generator. Synthetic records; nothing is built.
docker run --rm -i --network none --user "$user" -v "$PWD:/mail:ro" -v "$work:/work" "$python" python -I -B - <<'PY'
import copy, json, pathlib, sys
sys.path.insert(0, "/mail/tools/engine")
import images
data = images.load("/mail")
record = json.loads(pathlib.Path("/work/record.json").read_text())
build = data["lock"]["images"]["postfix"]["build"]
agent = dict(data["lock"]["images"]["agent"]["build"]["sources"])
agent["src/engine/a/agent/main.rs"] = images.sha256(data["agent_sources"]["src/engine/a/agent/main.rs"] + b"// changed\n")
package = data["inputs"]["package_hashes"].splitlines()
package[0] = (b"0" if package[0][:1] != b"0" else b"1") + package[0][1:]
cases = {"base": ("postfix", images.build_inputs("debian@sha256:" + "a" * 64, build["build_file_sha256"], build["package_hashes_sha256"])),
         "package": ("postfix", images.build_inputs(build["base_image"], build["build_file_sha256"], images.sha256(b"\n".join(package) + b"\n"))),
         "build-file": ("postfix", images.build_inputs(build["base_image"], images.sha256(data["inputs"]["oracle_build"] + b"RUN true\n"), build["package_hashes_sha256"])),
         "agent-source": ("agent", images.agent_inputs(agent))}
for name, (entry, inputs) in cases.items():
    changed = copy.deepcopy(record)
    assert changed["images"][entry]["inputs_sha256"] != inputs
    changed["images"][entry]["inputs_sha256"] = inputs
    pathlib.Path("/work/record-%s.json" % name).write_text(json.dumps(changed, indent=1))
pathlib.Path("/work/record-lock.json").write_text(json.dumps(dict(record, lock_sha256=images.sha256(b"another lock")), indent=1))
PY
for case in "base postfix: the image was built from other inputs" "package postfix: the image was built from other inputs" \
            "build-file postfix: the image was built from other inputs" "agent-source agent: the image was built from other inputs" \
            "lock the image record was made with another lock"; do
  for form in "--compose-json /work/compose.json" "--manifests /work/manifests.yaml" "--compose-file /work/generated/compose.yaml" "--chart /work/generated/chart"; do
    # shellcheck disable=SC2086
    refused "${case#* }" tool images.py admit /mail --image-record "/work/record-${case%% *}.json" $form
  done
  refused "${case#* }" tool definitions.py generate /mail /work/none --image-record "/work/record-${case%% *}.json"
done
[ ! -e "$work/none" ] || { echo "FAIL a refused record generated definitions" >&2; exit 1; }
echo "PASS a record of a Postfix image built from another base image, with a changed package or by a changed build file, of an agent built from a changed source file, and of another lock is refused by admission on Compose and Helm, as written and as the tools print them, and generates nothing (E-3)"

# E-3, one substitution each, through the deployment tools themselves. Compose: a second file that changes an image.
dovecot=$(sed -n 's/^LOCK dovecot published [^ ]* //p' "$work/lock.txt")
index=$(sed -n 's/^INDEX dovecot //p' "$work/lock.txt")
other=sha256:$(printf 'another image' | sha256sum | cut -d' ' -f1)
substitute() { # service, reference, expected refusal
  printf '{"services": {"%s": {"image": "%s"}}}\n' "$1" "$2" >"$work/override.yaml"
  compose -f "$work/generated/compose.yaml" -f "$work/override.yaml" >"$work/compose.json"
  refused "$3" admit --compose-json /work/compose.json
  # Helm has no value for an image, so the only way is to change the chart. The Compose file is changed too, as written.
  rm -rf "$work/chart" && cp -r "$work/generated/chart" "$work/chart"
  docker run --rm -i --network none --user "$user" -v "$work:/work" "$python" python -I -B - "$1" "$2" <<'PY'
import json, pathlib, sys
written = pathlib.Path("/work/generated/compose.yaml").read_text().split("\n")
body = next(i for i, line in enumerate(written) if not line.startswith("#"))
document = json.loads("\n".join(written[body:]))
assert document["services"][sys.argv[1]]["image"] != sys.argv[2]
document["services"][sys.argv[1]]["image"] = sys.argv[2]
pathlib.Path("/work/compose-written.yaml").write_text("\n".join(written[:body]) + "\n" + json.dumps(document, indent=1) + "\n")
template = pathlib.Path("/work/chart/templates/engine-a.yaml")
lines = template.read_text().split("\n")
at = next(i for i, line in enumerate(lines) if line.strip() == '"name": "%s",' % sys.argv[1])
assert lines[at + 1].strip().startswith('"image": ')
lines[at + 1] = '      "image": %s,' % json.dumps(sys.argv[2])
template.write_text("\n".join(lines))
PY
  helm "$work/chart" template mail-engine-a /chart "${chosen[@]}" >"$work/manifests.yaml"
  refused "$3" admit --manifests /work/manifests.yaml
  refused "$3" admit --chart /work/chart
  refused "$3" admit --compose-file /work/compose-written.yaml
}
substitute dovecot "docker.io/dovecot/dovecot:2.4.5" "is referenced by tag or without a digest"
substitute dovecot "docker.io/dovecot/dovecot" "is referenced by tag or without a digest"
substitute dovecot "${dovecot/@/:2.4.5@}" "carries a tag"
substitute dovecot "docker.io/dovecot/dovecot@$other" "is not the one in the lock"
substitute dovecot "$index" "is not the one in the lock"
substitute dovecot "registry.example.test/dovecot/dovecot@${dovecot#*@}" "is not in the lock"
substitute postfix "mail-engine-a-registry:5000/postfix@$other" "is not the one in the lock"
substitute rspamd "$dovecot" "deploys dovecot 2 times"
# The agent image: only the one of the lock and this run's record, and only as the install step.
agent="$registry/agent@$agent_built"
substitute agent "$registry/agent:latest" "is referenced by tag or without a digest"
substitute agent "$registry/agent" "is referenced by tag or without a digest"
substitute agent "${agent/@/:1@}" "carries a tag"
substitute agent "$registry/agent@$other" "is not the one in the lock"
substitute agent "$registry/other@$agent_built" "is not in the lock"
substitute agent "registry.example.test/mail/agent@$agent_built" "is not in the lock"
substitute agent "mail-engine-a.invalid/test-built/agent@sha256:$(printf '0%.0s' {1..64})" "is not in the lock"
substitute agent "$dovecot" "is the image of dovecot, not the agent image"
substitute agent "$registry/postfix@$built" "is the image of postfix, not the agent image"
substitute dovecot "$agent" "the agent image is not a program image"
substitute postfix "$agent" "the agent image is not a program image"
echo "PASS substitutions refused on Compose and Helm, as written and as the tools print them: a tag, a missing digest, a tag beside the digest, another digest, the index of every processor type, another repository, another Postfix build, another program's image; for the agent a tag, a missing digest, another digest, another repository, the reference that cannot be pulled, a program image as the agent, and the agent image as a program (E-3)"

# E-3: neither definition has a value that overrides an image, or anything else.
for value in image=example.test/x image.tag=latest postfix.image.digest="$other" images.dovecot="$dovecot" global.imageRegistry=example.test engine=b \
             addresses.postfix=10.43.0.25 addresses.dovecot=dovecot.example.test addresses.rspamd=10.43.0.0/16 addresses.dovecot=10.43.24.24:993 \
             resolver=resolver.example.test resolver=10.43.0.256 resolver= service.type=NodePort ports.imaps=993 hostNetwork=true \
             networkPolicy.enabled=false networkPolicy.dns=true dnsPolicy=ClusterFirst hostAliases.relay=192.0.2.9 \
             agent.image="$dovecot" images.agent="$dovecot" agent.port=2610 ports.agent=2610 agent.service=true agent.enabled=false addresses.agent=10.43.26.10; do
  refused "values don't meet the specifications of the schema" helm "$work/generated/chart" template mail-engine-a /chart "${chosen[@]}" --set "$value"
done
DOVECOT_IMAGE=example.test/x IMAGE=example.test/x TAG=latest compose -f "$work/generated/compose.yaml" >"$work/compose.json"
admit --compose-json /work/compose.json >/dev/null
# With the engine selected and an address missing the chart does not render at all.
refused "values don't meet the specifications of the schema" helm "$work/generated/chart" template mail-engine-a /chart --set engine=a
refused "values don't meet the specifications of the schema" helm "$work/generated/chart" template mail-engine-a /chart --set engine=a --set addresses.dovecot=10.43.24.24 --set resolver=192.0.2.53
echo "PASS no chart value and no environment variable changes an image; the only values besides the selection are three IPv4 addresses, and no value names a port, a Service type, a policy, a host name, a lookup or anything of the agent (E-3, E-20)"

# E-20 and the hardening part of E-23, through Helm itself: a chart that opens one thing more than the profile's
# links is refused on what "helm template" prints, and as written. Each line changes a copy of the generated chart.
opened() { # what the refusal must say, then a Python statement that changes "docs", the chart's documents
  rm -rf "$work/chart" && cp -r "$work/generated/chart" "$work/chart"
  docker run --rm -i --network none --user "$user" -v "$work:/work" "$python" python -I -B - "$2" <<'PY'
import json, pathlib, sys
template = pathlib.Path("/work/chart/templates/engine-a.yaml")
lines = template.read_text().split("\n")
first = next(i for i, line in enumerate(lines) if line == "{")
last = max(i for i, line in enumerate(lines) if line == "}")
docs = [json.loads(part) for part in "\n".join(lines[first:last + 1]).split("\n---\n")]
def named(kind, name):
    return next(d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name)
def pod(program):
    return named("StatefulSet", "mail-engine-a-" + program)["spec"]["template"]["spec"]
exec(sys.argv[1])
body = "\n---\n".join(json.dumps(d, indent=1) for d in docs)
template.write_text("\n".join(lines[:first] + [body] + lines[last + 1:]))
PY
  helm "$work/chart" template mail-engine-a /chart "${chosen[@]}" >"$work/manifests.yaml"
  refused "$1" tool definitions.py hardening /mail --manifests /work/manifests.yaml
  refused "$1" tool definitions.py hardening /mail --chart /work/chart
}
lookup='{"to": [{"namespaceSelector": {}}], "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}'
opened "NetworkPolicy mail-engine-a-postfix: is not the generated policy" "named('NetworkPolicy', 'mail-engine-a-postfix')['spec']['egress'].append($lookup)"
opened "NetworkPolicy mail-engine-a: is not the generated policy" "named('NetworkPolicy', 'mail-engine-a')['spec']['egress'].append($lookup)"
opened "NetworkPolicy mail-engine-a-rspamd: is not the generated policy" "named('NetworkPolicy', 'mail-engine-a-rspamd')['spec']['egress'].append({'to': [{'ipBlock': {'cidr': '0.0.0.0/0'}}]})"
opened "NetworkPolicy mail-engine-a-postfix: is not the generated policy" "named('NetworkPolicy', 'mail-engine-a-postfix')['spec']['ingress'].append({'from': [{'ipBlock': {'cidr': '0.0.0.0/0'}}], 'ports': [{'protocol': 'TCP', 'port': 2525}]})"
opened "NetworkPolicy mail-engine-a-dovecot: is not the generated policy" "named('NetworkPolicy', 'mail-engine-a-dovecot')['spec']['ingress'][0]['ports'].append({'protocol': 'TCP', 'port': 10993})"
opened "NetworkPolicy mail-engine-a-dovecot: is not the generated policy" "named('NetworkPolicy', 'mail-engine-a-dovecot')['spec']['ingress'][0].pop('ports')"
opened "NetworkPolicy mail-engine-a-lookup is not one of the engine's objects" "docs.append({'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy', 'metadata': {'name': 'mail-engine-a-lookup'}, 'spec': {'podSelector': {}, 'policyTypes': ['Egress'], 'egress': [$lookup]}})"
opened "NetworkPolicy mail-engine-a is missing" "docs.remove(named('NetworkPolicy', 'mail-engine-a'))"
opened "Service mail-engine-a-postfix: is not the generated cluster-internal Service" "named('Service', 'mail-engine-a-postfix')['spec'].update(type='NodePort', clusterIP='10.43.0.25', ports=[{'port': 25, 'targetPort': 2525, 'nodePort': 30025}])"
opened "Service mail-engine-a-dovecot: is not the generated cluster-internal Service" "named('Service', 'mail-engine-a-dovecot')['spec'].update(type='LoadBalancer')"
opened "Service mail-engine-a-dovecot: is not the generated cluster-internal Service" "named('Service', 'mail-engine-a-dovecot')['spec']['ports'].append({'name': 'imaps', 'protocol': 'TCP', 'port': 993, 'targetPort': 10993})"
opened "Service mail-engine-a-rspamd: is not the generated cluster-internal Service" "named('Service', 'mail-engine-a-rspamd')['spec'].update(externalIPs=['192.0.2.1'])"
opened "Service mail-engine-a-imap is not one of the engine's objects" "docs.append({'apiVersion': 'v1', 'kind': 'Service', 'metadata': {'name': 'mail-engine-a-imap'}, 'spec': {'type': 'NodePort', 'selector': {'app.kubernetes.io/name': 'mail-engine-a-dovecot'}, 'ports': [{'port': 993, 'targetPort': 10993}]}})"
opened "Ingress mail is not one of the engine's objects" "docs.append({'apiVersion': 'networking.k8s.io/v1', 'kind': 'Ingress', 'metadata': {'name': 'mail'}, 'spec': {}})"
opened "container: holds ports" "pod('postfix')['containers'][0]['ports'] = [{'containerPort': 2525, 'hostPort': 25}]"
opened "pod: holds hostNetwork" "pod('dovecot')['hostNetwork'] = True"
opened "StatefulSet mail-engine-a-postfix: the name lookup is not the generated one" "pod('postfix')['dnsPolicy'] = 'ClusterFirst'; pod('postfix').pop('dnsConfig')"
opened "StatefulSet mail-engine-a-rspamd: the name lookup is not the generated one" "pod('rspamd')['dnsConfig']['nameservers'].append('10.43.0.10')"
opened "StatefulSet mail-engine-a-postfix: the name lookup is not the generated one" "pod('postfix')['hostAliases'].append({'ip': '192.0.2.9', 'hostnames': ['relay']})"
opened "StatefulSet mail-engine-a-postfix: the name lookup is not the generated one" "pod('postfix')['hostAliases'][0]['ip'] = '192.0.2.9'"
# The agent (order step 8, 8c), through Helm itself: its port in a Service or a policy, and any change to the install
# step or to what a workload mounts and runs.
control='{"protocol": "TCP", "port": 2610}'
install="pod('postfix')['initContainers'][0]"
opened "Service mail-engine-a-dovecot: names the agent's port 2610" "named('Service', 'mail-engine-a-dovecot')['spec']['ports'].append({'name': 'agent', 'protocol': 'TCP', 'port': 2610, 'targetPort': 2610})"
opened "Service mail-engine-a-postfix: names the agent's port 2610" "named('Service', 'mail-engine-a-postfix')['spec'].update(type='NodePort', clusterIP='10.43.0.25', ports=[{'port': 2610, 'targetPort': 2610, 'nodePort': 32610}])"
opened "Service mail-engine-a-agent is not one of the engine's objects" "docs.append({'apiVersion': 'v1', 'kind': 'Service', 'metadata': {'name': 'mail-engine-a-agent'}, 'spec': {'selector': {'app.kubernetes.io/part-of': 'mail-engine-a'}, 'ports': [{'port': 2610}]}})"
opened "NetworkPolicy mail-engine-a-rspamd: names the agent's port 2610" "named('NetworkPolicy', 'mail-engine-a-rspamd')['spec']['ingress'].append({'from': [{'namespaceSelector': {}}], 'ports': [$control]})"
opened "NetworkPolicy mail-engine-a-postfix: names the agent's port 2610" "named('NetworkPolicy', 'mail-engine-a-postfix')['spec']['ingress'].append({'from': [{'podSelector': {'matchLabels': {'app.kubernetes.io/name': 'mail'}}}], 'ports': [$control]})"
opened "NetworkPolicy mail-engine-a: names the agent's port 2610" "named('NetworkPolicy', 'mail-engine-a')['spec']['ingress'].append({'ports': [$control]})"
opened "NetworkPolicy mail-engine-a-dovecot: names the agent's port 2610" "named('NetworkPolicy', 'mail-engine-a-dovecot')['spec']['ingress'][0]['ports'].append({'protocol': 'TCP', 'port': 2000, 'endPort': 3000})"
opened "NetworkPolicy mail-engine-a-control is not one of the engine's objects" "docs.append({'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy', 'metadata': {'name': 'mail-engine-a-control'}, 'spec': {'podSelector': {}, 'policyTypes': ['Ingress'], 'ingress': [{'ports': [$control]}]}})"
opened "container: holds ports" "pod('rspamd')['containers'][0]['ports'] = [{'containerPort': 2610, 'hostPort': 2610}]"
opened "install step: holds ports" "${install}['ports'] = [{'containerPort': 2610}]"
opened "the pod must hold exactly one init container" "pod('postfix')['initContainers'].append(dict(${install}, name='agent-2'))"
opened "the pod must hold exactly one init container" "pod('dovecot').pop('initContainers')"
opened "install step: the name or command is not the one in the profile" "${install}['command'] = ['/fp-mail-engine-agent', 'run', 'postfix']"
opened "install step: the name or command is not the one in the profile" "${install}['args'] = ['install', '/revision']"
opened "install step: runs as user 0, group 65532" "${install}['securityContext']['runAsUser'] = 0"
opened "install step: runs as user 995, group 65532" "${install}['securityContext']['runAsUser'] = 995"
opened "install step: runs as user 65532, group 65532, runAsNonRoot None" "${install}['securityContext'].pop('runAsNonRoot')"
opened "install step: does not drop every capability, or adds one" "${install}['securityContext']['capabilities']['add'] = ['DAC_OVERRIDE']"
opened "install step: has no securityContext" "${install}.pop('securityContext')"
opened "install step: may gain privilege or is privileged" "${install}['securityContext']['privileged'] = True"
opened "install step: the root file system is not read-only" "${install}['securityContext']['readOnlyRootFilesystem'] = False"
opened "install step: the mounts are not exactly the agent volume" "${install}['volumeMounts'].append({'name': 'postfix-revision', 'mountPath': '/revision', 'readOnly': False})"
opened "install step: the mounts are not exactly the agent volume" "${install}['volumeMounts'].append({'name': 'postfix-agent', 'mountPath': '/secrets/agent', 'readOnly': True})"
opened "the container name or command is not the one in the profile" "pod('rspamd')['containers'][0]['command'] = ['/usr/bin/rspamd', '-f', '-c', '/revision/current/rspamd/rspamd.conf']"
opened "which the workload mounts read-only" "[m for m in pod('dovecot')['containers'][0]['volumeMounts'] if m['name'] == 'agent'][0]['readOnly'] = False"
opened "which the workload mounts read-only" "pod('dovecot')['containers'][0]['volumeMounts'] = [m for m in pod('dovecot')['containers'][0]['volumeMounts'] if m['name'] != 'agent']"
opened "which the workload mounts read-only" "[v for v in pod('dovecot')['volumes'] if v['name'] == 'agent'][0].update(emptyDir=None, hostPath={'path': '/usr/local/bin'})"
opened "another secret, a projected or another volume is refused" "[m for m in pod('rspamd')['containers'][0]['volumeMounts'] if m['name'] == 'rspamd-agent'][0]['readOnly'] = False"
opened "another secret, a projected or another volume is refused" "[m for m in pod('rspamd')['containers'][0]['volumeMounts'] if m['name'] == 'rspamd-agent'][0]['mountPath'] = '/secrets/other'"
opened "another secret, a projected or another volume is refused" "[v for v in pod('rspamd')['volumes'] if v['name'] == 'rspamd-agent'][0].update(secret=None, hostPath={'path': '/srv/keys'})"
opened "another secret, a projected or another volume is refused" "[v for v in pod('rspamd')['volumes'] if v['name'] == 'rspamd-agent'][0]['secret']['secretName'] = 'mail-engine-a-postfix-agent'"
opened "another secret, a projected or another volume is refused" "pod('rspamd')['volumes'].append({'name': 'more', 'secret': {'secretName': 'mail-engine-a-postfix-tls'}}); pod('rspamd')['containers'][0]['volumeMounts'].append({'name': 'more', 'mountPath': '/secrets/more', 'readOnly': True})"
echo "PASS an opening for the agent beyond the closed set is refused as Helm renders it and as written: its port in a Service, a node port, a policy rule, a port range, a new Service or policy, a container or host port; a second or missing init container; the install step with another command, arguments, root, another user, a capability, privilege, a writable root, no securityContext, or another mount; a workload with another command, the agent volume writable, missing or from a host path, the agent's secret writable, elsewhere, from a host path or another workload's, and a third secret (order step 8, 8c; E-20; E-23, hardening part)"
echo "PASS an opening beyond the profile's links is refused as Helm renders it and as written: name lookup allowed by a policy, an address block, another port or peer, a policy added or removed, a node port, a load balancer, an external address, another Service, an Ingress, a host port, the host network, the cluster's resolver, a second resolver, and a host alias added or pointed elsewhere (E-20; E-23, hardening part)"

# The hardening part of E-23, through Compose itself: a second file that departs from the profile.
depart() { # an override for the postfix or dovecot service, then the expected refusal
  printf '{"services": %s}\n' "$1" >"$work/override.yaml"
  compose -f "$work/generated/compose.yaml" -f "$work/override.yaml" >"$work/compose.json"
  refused "$2" tool definitions.py hardening /mail --compose-json /work/compose.json
}
depart '{"postfix": {"ports": ["25:25"]}}' "Compose service postfix: holds ports"
depart '{"dovecot": {"user": "0:0"}}' "Compose service dovecot: runs as user '0:0'"
depart '{"dovecot": {"read_only": false}}' "Compose service dovecot: the root file system is not read-only"
depart '{"dovecot": {"cap_add": ["NET_ADMIN"]}}' "Compose service dovecot: adds the capabilities"
depart '{"dovecot": {"privileged": true}}' "Compose service dovecot: holds privileged"
depart '{"dovecot": {"network_mode": "host", "networks": !reset null}}' "Compose service dovecot: holds network_mode"
depart '{"dovecot": {"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]}}' "Compose service dovecot: the mounts are not exactly the named volumes"
echo "PASS departures from the hardening profile refused as Compose reads them: a published port, root, a writable root, a capability, privilege, the host network, a host path (E-23, hardening part)"
# The agent, through Compose itself.
depart '{"postfix": {"ports": ["2610:2610"]}}' "Compose service postfix: holds ports"
depart '{"rspamd": {"expose": ["2610"]}}' "Compose service rspamd: holds expose"
depart '{"rspamd": {"entrypoint": ["/usr/bin/rspamd", "-f", "-c", "/revision/current/rspamd/rspamd.conf"]}}' "Compose service rspamd: the command is not the one in the profile"
depart '{"rspamd": {"command": ["--shell"]}}' "Compose service rspamd: the command is not the one in the profile"
depart '{"dovecot": {"depends_on": !reset null}}' "Compose service dovecot: does not wait for the install step"
depart '{"dovecot": {"volumes": [{"type": "volume", "source": "agent", "target": "/agent", "read_only": false}]}}' "Compose service dovecot: the mounts are not exactly the named volumes"
depart '{"dovecot": {"volumes": [{"type": "volume", "source": "dovecot-agent", "target": "/secrets/agent", "read_only": false}]}}' "Compose service dovecot: the mounts are not exactly the named volumes"
depart '{"dovecot": {"volumes": [{"type": "volume", "source": "postfix-agent", "target": "/secrets/agent", "read_only": true}]}}' "Compose service dovecot: the mounts are not exactly the named volumes"
depart '{"dovecot": {"volumes": [{"type": "volume", "source": "postfix-agent", "target": "/secrets/more", "read_only": true}]}}' "Compose service dovecot: the mounts are not exactly the named volumes"
depart '{"dovecot": {"volumes": [{"type": "bind", "source": "/srv/keys", "target": "/secrets/agent", "read_only": true}]}}' "Compose service dovecot: the mounts are not exactly the named volumes"
depart '{"agent": {"entrypoint": ["/fp-mail-engine-agent", "run", "postfix"]}}' "Compose service agent: the command is not the one in the profile"
depart '{"agent": {"command": ["install", "/revision"]}}' "Compose service agent: the command is not the one in the profile"
depart '{"agent": {"user": "0:0"}}' "Compose service agent: runs as user '0:0'"
depart '{"agent": {"user": "995:995"}}' "Compose service agent: runs as user '995:995'"
depart '{"agent": {"cap_add": ["DAC_OVERRIDE"]}}' "Compose service agent: adds the capabilities"
depart '{"agent": {"privileged": true}}' "Compose service agent: holds privileged"
depart '{"agent": {"read_only": false}}' "Compose service agent: the root file system is not read-only"
depart '{"agent": {"network_mode": !reset null, "networks": ["engine"]}}' "Compose service agent: has a network"
depart '{"agent": {"network_mode": "host"}}' "Compose service agent: has a network"
depart '{"agent": {"ports": ["2610:2610"], "network_mode": !reset null}}' "Compose service agent: holds networks, ports"
depart '{"agent": {"volumes": [{"type": "volume", "source": "postfix-revision", "target": "/revision"}]}}' "Compose service agent: the mounts are not exactly the agent volume"
depart '{"agent": {"volumes": [{"type": "bind", "source": "/usr/local/bin", "target": "/agent"}]}}' "Compose service agent: the mounts are not exactly the agent volume"
depart '{"agent": {"restart": "always"}}' "Compose service agent: restart is not no"
depart '{"shell": {"profiles": ["engine-a"], "image": "example.test/shell", "volumes": ["agent:/agent"]}}' "the Compose services must be exactly postfix, dovecot, rspamd, and agent"
depart '{"agent-2": {"profiles": ["engine-a"], "image": "example.test/agent", "network_mode": "none"}}' "the Compose services must be exactly postfix, dovecot, rspamd, and agent"
echo "PASS departures for the agent refused as Compose reads them: its port published or exposed; a workload with another command, not waiting for the install step, the agent volume writable, the agent's secret writable, another workload's, at a second path or from a host path; the install step with another command, root, another user, a capability, privilege, a writable root, a network, a published port, another volume, a host path or a restart; a fifth service (order step 8, 8c; E-23, hardening part)"

if [ "${1:-}" != --no-registry ]; then
  # The lock deploys the linux/amd64 manifest. The registry must list exactly that manifest under the digest the
  # baseline pins, which is the one the inventory and the licence inventory were taken from.
  while read -r _ program reference; do
    docker manifest inspect "$reference" | tool images.py registry /mail "$program"
  done < <(grep '^INDEX ' "$work/lock.txt")
fi

# E-26 and E-34: the gate is closed, and no file that goes into a release and no installation document names an
# engine image. The check holds the list of those files (RELEASE_FILES); tools/release.sh runs the same check before
# it reads a key, and again on what it produced. Exit 3 is "closed".
code=0
tool images.py release-gate /mail >"$work/gate.txt" || code=$?
cat "$work/gate.txt"
[ "$code" = 3 ] || { echo "FAIL the release gate must be closed with no engine image named in a release file; exit $code" >&2; exit 1; }
grep -q '^CLOSED agent is test-built' "$work/gate.txt" && grep -q '^CLOSED postfix is test-built' "$work/gate.txt" \
  || { echo "FAIL the release gate does not name both test-built images" >&2; exit 1; }
grep -q '^CLOSED the licence review is not recorded as approved (E-26)' "$work/gate.txt" \
  || { echo "FAIL the release gate does not say that the licence review is not approved" >&2; exit 1; }
# The root Dockerfile, a release file, declares the stage that builds the agent image, and that alone trips nothing.
# A release file that would build or push that stage, or that names the lock, still fails.
printf 'docker build --target engine-a-agent -t registry.example.test/mail/agent --push .\n' >"$work/release-step.sh"
refused "names engine-a-agent while the gate is closed" tool images.py release-gate /mail /work/release-step.sh
printf 'jq .images.agent parity/engine-images.json\n' >"$work/release-step.sh"
refused "names parity/engine-images.json while the gate is closed" tool images.py release-gate /mail /work/release-step.sh
{ cat Dockerfile; printf 'COPY --from=engine-a-agent /fp-mail-engine-agent /usr/local/bin/\n'; } >"$work/Dockerfile"
docker run --rm -i --network none --user "$user" -v "$PWD:/mail:ro" -v "$work:/work:ro" "$python" python -I -B - <<'PY' >"$work/gate-dockerfile.txt"
import pathlib, sys
sys.path.insert(0, "/mail/tools/engine")
import images
for line in images.release_gate(images.load("/mail"), [("Dockerfile", pathlib.Path("/work/Dockerfile").read_text())])[1]:
    print(line)
PY
grep -qF "Dockerfile names the stage engine-a-agent outside its one declaration" "$work/gate-dockerfile.txt" \
  && grep -qF "the stage a release builds is, or holds, the agent" "$work/gate-dockerfile.txt" \
  || { cat "$work/gate-dockerfile.txt" >&2; echo "FAIL a Dockerfile whose released stage takes the agent is not refused" >&2; exit 1; }
# PRD 0093 E-2: the engine interface has one version, written once. Besides the definition, the constant that a test
# holds to it, the lock of published versions and the fixtures that name it, no file of the engine, of Mail's hosting
# layer, of their tests or of the deployment definitions writes that version; and the settings Mail declares, and the
# code that answers for them, know nothing of an engine, so they are the same whichever is selected.
interface=$(grep -c '^ "version": "[0-9]*\.[0-9]*\.[0-9]*",$' src/engine/contract.json)
[ "$interface" = 1 ] || { echo "FAIL src/engine/contract.json does not write its version exactly once" >&2; exit 1; }
interface=$(sed -n 's/^ "version": "\([0-9.]*\)",$/\1/p' src/engine/contract.json)
grep -rnF -- "\"$interface\"" src/engine src/hosting tests/engine tests/engine-a tests/engine.sh tests/engine-a.sh deploy/engine-a tools/engine parity/engine-a-allow-list.json parity/engine-images.json \
  | grep -v -e '^src/engine/contract.json:[0-9]*: "version": ' -e '^src/engine/mod.rs:[0-9]*:pub const VERSION: &str = ' -e '^src/engine/contract.rs:[0-9]*:const LOCKED: ' \
      -e '^src/engine/fixtures.json:[0-9]*: "contract": ' -e '^src/engine/fixtures.json:[0-9]*: *"interface": ' >"$work/versions.txt" || true
nothing <"$work/versions.txt" || { cat "$work/versions.txt" >&2; echo "FAIL the version of the engine interface is written outside its definition" >&2; exit 1; }
[ "$(grep -c "^pub const VERSION: &str = \"$interface\";" src/engine/mod.rs)" = 1 ] && [ "$(grep -c "^ \"contract\": \"$interface\",$" src/engine/fixtures.json)" = 1 ] \
  || { echo "FAIL the interface in code and the fixtures do not each name version $interface once" >&2; exit 1; }
grep -n -i -e 'engine' -e 'hosting' -e 'postfix' -e 'dovecot' -e 'rspamd' tests/settings-declared.json package.py src/settings.rs >"$work/declared.txt" || true
nothing <"$work/declared.txt" || { cat "$work/declared.txt" >&2; echo "FAIL a settings declaration, or the code that answers for the settings, names an engine or hosting" >&2; exit 1; }
echo "PASS the engine interface has one version ($interface), written once in src/engine/contract.json and named once by the interface in code and by the fixtures; no settings declaration and nothing that answers for the settings names an engine or hosting, so they do not vary with the engine (E-2)"
echo "PASS the release gate is closed: Postfix and the agent are test-built and the licence review is not approved; no release file names an engine image or builds the agent's stage (E-26, E-34)"
