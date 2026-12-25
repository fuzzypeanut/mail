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
# "docker compose config", "helm lint" and "helm template". There is no renderer and no agent yet (order step 8):
# the configuration the workloads would read is a marked placeholder.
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

tool test_images.py
echo "PASS image lock self-tests: a tag, a digest or a repository that is not in the lock, and a version that differs from the baseline, are refused"
tool test_definitions.py
echo "PASS definition self-tests: every departure from the hardening profile, and an image changed without the lock, are refused"

# E-34: the lock agrees with the baseline, the Postfix build inputs and the licence inventory.
tool images.py verify /mail | tee "$work/lock.txt"
# E-34, and the hardening part of E-23: the shipped definitions are what the lock and the recorded profile generate.
tool definitions.py check /mail

# E-1: with no engine selected, neither definition holds a workload.
docker compose -f "$definitions/compose.yaml" config --services | nothing
helm "$PWD/$definitions/chart" lint /chart >/dev/null
helm "$PWD/$definitions/chart" template mail-engine-a /chart | nothing
echo "PASS with no engine selected the Compose file starts no service and the chart renders no object (E-1, for these definitions)"

# The definitions as the deployment tools read them.
compose -f "$definitions/compose.yaml" >"$work/compose.json"
helm "$PWD/$definitions/chart" template mail-engine-a /chart "${chosen[@]}" >"$work/manifests.yaml"
tool definitions.py hardening /mail --compose-json /work/compose.json
tool definitions.py hardening /mail --manifests /work/manifests.yaml
# E-3: the shipped definitions cannot be deployed. Postfix is test-built, and they hold its placeholder.
for form in "--compose-file /mail/$definitions/compose.yaml" "--compose-json /work/compose.json" \
            "--chart /mail/$definitions/chart" "--manifests /work/manifests.yaml"; do
  # shellcheck disable=SC2086
  refused "postfix is test-built and this deployment has no image record" tool images.py admit /mail $form
done
echo "PASS the shipped definitions are refused for deployment: Postfix is test-built and they hold its placeholder (E-3)"

# What a test run does once it has built Postfix and pushed it to a registry inside its test network. No image is
# built here: the record is synthetic, and shows only that admission then passes and what it still refuses.
built=sha256:$(printf 'synthetic image of tests/engine.sh' | sha256sum | cut -d' ' -f1)
tool images.py record /mail mail-engine-a-registry:5000/postfix "$built" >"$work/record.json"
refused "is not in a registry inside the test network" tool images.py record /mail docker.io/fuzzypeanut/postfix "$built"
docker run --rm --network none --user "$user" -v "$PWD:/mail:ro" -v "$work:/work" "$python" \
  python -I -B /mail/tools/engine/definitions.py generate /mail /work/generated --image-record /work/record.json >/dev/null
admit() { tool images.py admit /mail --image-record /work/record.json "$@"; }
compose -f "$work/generated/compose.yaml" >"$work/compose.json"
helm "$work/generated/chart" template mail-engine-a /chart "${chosen[@]}" >"$work/manifests.yaml"
admit --compose-json /work/compose.json
admit --manifests /work/manifests.yaml
tool definitions.py hardening /mail --compose-json /work/compose.json
tool definitions.py hardening /mail --manifests /work/manifests.yaml

# E-3, one substitution each, through the deployment tools themselves. Compose: a second file that changes an image.
dovecot=$(sed -n 's/^LOCK dovecot published [^ ]* //p' "$work/lock.txt")
index=$(sed -n 's/^INDEX dovecot //p' "$work/lock.txt")
other=sha256:$(printf 'another image' | sha256sum | cut -d' ' -f1)
substitute() { # service, reference, expected refusal
  printf '{"services": {"%s": {"image": "%s"}}}\n' "$1" "$2" >"$work/override.yaml"
  compose -f "$work/generated/compose.yaml" -f "$work/override.yaml" >"$work/compose.json"
  refused "$3" admit --compose-json /work/compose.json
  # Helm has no value for an image, so the only way is to change the chart.
  rm -rf "$work/chart" && cp -r "$work/generated/chart" "$work/chart"
  docker run --rm -i --network none --user "$user" -v "$work:/work" "$python" python -I -B - "$1" "$2" <<'PY'
import json, pathlib, sys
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
}
substitute dovecot "docker.io/dovecot/dovecot:2.4.5" "is referenced by tag or without a digest"
substitute dovecot "docker.io/dovecot/dovecot" "is referenced by tag or without a digest"
substitute dovecot "${dovecot/@/:2.4.5@}" "carries a tag"
substitute dovecot "docker.io/dovecot/dovecot@$other" "is not the one in the lock"
substitute dovecot "$index" "is not the one in the lock"
substitute dovecot "registry.example.test/dovecot/dovecot@${dovecot#*@}" "is not in the lock"
substitute postfix "mail-engine-a-registry:5000/postfix@$other" "is not the one in the lock"
substitute rspamd "$dovecot" "deploys dovecot 2 times"
echo "PASS substitutions refused on Compose and Helm: a tag, a missing digest, a tag beside the digest, another digest, the index of every processor type, another repository, another Postfix build, another program's image (E-3)"

# E-3: neither definition has a value that overrides an image, or anything else.
for value in image=example.test/x image.tag=latest postfix.image.digest="$other" images.dovecot="$dovecot" global.imageRegistry=example.test engine=b \
             addresses.postfix=10.43.0.25 addresses.dovecot=dovecot.example.test addresses.rspamd=10.43.0.0/16 addresses.dovecot=10.43.24.24:993 \
             resolver=resolver.example.test resolver=10.43.0.256 resolver= service.type=NodePort ports.imaps=993 hostNetwork=true \
             networkPolicy.enabled=false networkPolicy.dns=true dnsPolicy=ClusterFirst hostAliases.relay=192.0.2.9; do
  refused "values don't meet the specifications of the schema" helm "$work/generated/chart" template mail-engine-a /chart "${chosen[@]}" --set "$value"
done
DOVECOT_IMAGE=example.test/x IMAGE=example.test/x TAG=latest compose -f "$work/generated/compose.yaml" >"$work/compose.json"
admit --compose-json /work/compose.json >/dev/null
# With the engine selected and an address missing the chart does not render at all.
refused "values don't meet the specifications of the schema" helm "$work/generated/chart" template mail-engine-a /chart --set engine=a
refused "values don't meet the specifications of the schema" helm "$work/generated/chart" template mail-engine-a /chart --set engine=a --set addresses.dovecot=10.43.24.24 --set resolver=192.0.2.53
echo "PASS no chart value and no environment variable changes an image; the only values besides the selection are three IPv4 addresses, and no value names a port, a Service type, a policy, a host name or a lookup (E-3, E-20)"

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

if [ "${1:-}" != --no-registry ]; then
  # The lock deploys the linux/amd64 manifest. The registry must list exactly that manifest under the digest the
  # baseline pins, which is the one the inventory and the licence inventory were taken from.
  while read -r _ program reference; do
    docker manifest inspect "$reference" | tool images.py registry /mail "$program"
  done < <(grep '^INDEX ' "$work/lock.txt")
fi

# E-26 and E-34: the gate is closed, and no file that goes into a release names an engine image. Exit 3 is "closed".
code=0
tool images.py release-gate /mail README.md package.py Dockerfile Web.Dockerfile tools/release.sh tools/release.py \
  .github/workflows/release.yml .claude/skills/release/SKILL.md || code=$?
[ "$code" = 3 ] || { echo "FAIL the release gate must be closed with no engine image named in a release file; exit $code" >&2; exit 1; }
echo "PASS the release gate is closed: Postfix is test-built and the licence review is not approved; no release file names an engine image (E-26, E-34)"
