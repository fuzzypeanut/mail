#!/usr/bin/env bash
# Build a throwaway signed Mail manifest from the current sources and validate it against the platform schema
# (FP_PLATFORM_DIR, the platform checkout tests/compat.sh fetches).
set -euo pipefail
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
cd "$(dirname "$0")/.."
platform=$(cd "${FP_PLATFORM_DIR:?Set FP_PLATFORM_DIR to a platform checkout, or run bash tests/compat.sh}" && pwd)
dist=${FP_TEST_DIST:?Set FP_TEST_DIST to the built module}
docker run --rm --network bridge -v "$PWD:/mail:ro" -v "$platform/contracts:/contracts:ro" -v "$dist:/dist:ro" "$python" sh -ec '
    pip install -q --disable-pip-version-check --no-cache-dir --require-hashes -r /mail/tests/manifest-requirements.lock >/dev/null
    work=$(mktemp -d); mkdir -p "$work/operator" "$work/ca" "$work/packages"
    openssl genpkey -algorithm ED25519 -out "$work/ca/publisher.key"
    public=$(openssl pkey -in "$work/ca/publisher.key" -pubout -outform DER | tail -c 32 | base64 | tr "+/" "-_" | tr -d "=")
    printf "{\"org.fuzzypeanut.fixture-key\":{\"publisher\":\"org.fuzzypeanut\",\"namespace\":\"org.fuzzypeanut\",\"status\":\"active\",\"public_key\":\"%s\"}}" "$public" > "$work/trust.json"
    printf "fixture-oci-manifest" > "$work/image"; digest=$(sha256sum "$work/image" | cut -d" " -f1); cp "$work/image" "$work/packages/$digest"
    python -B /mail/package.py "$work" "localhost/fuzzypeanut-mail@sha256:$digest" /dist/main.js "$work/trust.json"
    python -B - "$work/operator/mail-manifest.json" <<PY
import json, sys
from jsonschema import Draft202012Validator
schema = json.load(open("/contracts/plugin-manifest.schema.json"))
manifest = json.load(open(sys.argv[1]))
errors = sorted(Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).iter_errors(manifest), key=lambda e: e.path)
for error in errors: print("SCHEMA", list(error.path), error.message[:200])
assert not errors
assert manifest["publisher"] == "org.fuzzypeanut" and manifest["id"].startswith("org.fuzzypeanut.") \
    and "org.example" not in json.dumps(manifest), (manifest["publisher"], manifest["id"])  # PRD 0040 R-12
print("PASS signed Mail manifest validates against the platform manifest schema")
# Optional Files and Office consumption with byte-identical copies of the authoritative 1.0.0 contracts
# (components/files/files-resources.openapi.json and contracts/capabilities/office-resources.openapi.json).
import hashlib
pinned = {"/files-resources.openapi.json": "2e268e8a4c11cea3",
          "/office-resources.openapi.json": "1263793bf82b024d"}
consumed = {c["id"]: c for c in manifest["capabilities"]["consumed"]}
expected = {"org.fuzzypeanut.files.resources": "/files-resources.openapi.json", **{f"org.fuzzypeanut.{a}.resources": "/office-resources.openapi.json"
            for a in ("documents", "spreadsheets", "presentations")}}
for capability, path in expected.items():
    entry = consumed[capability]
    assert entry["optional"] is True and entry["range"] == ">=1.0.0 <2.0.0" and entry["contract"]["path"] == path, entry
    digest = hashlib.sha256(open("/mail" + path, "rb").read()).hexdigest()
    assert entry["contract"]["digest"] == "sha256:" + digest and digest.startswith(pinned[path]), (capability, digest)
assert "org.fuzzypeanut.contacts.lookup" in consumed and consumed["org.fuzzypeanut.contacts.lookup"]["optional"] is True
print("PASS Mail optionally consumes Files and the three Office providers with byte-identical copies of the authoritative contracts")
# PRD 0099: mail for applications has routes with a permission of their own that is optional, one use of the receiver
# interface of the platform with its published file, and one capability for sending.
published = {i["id"]: i["versions"] for i in json.load(open("/contracts/services/interfaces.json"))["interfaces"]}["fp.mail.receiver"]
receiver = consumed["fp.mail.receiver"]
assert (receiver["providers"], receiver["returnRoute"], receiver["optional"]) == ("many", "receiver", True), receiver
assert receiver["contract"]["digest"] in [v["digest"] for v in published if v["version"] == "1.0.0"], receiver
prefix, routing = "/api/v1/plugins/org.fuzzypeanut.mail", "org.fuzzypeanut.mail.routing"
assert {r["id"]: (r["prefix"], r["permission"]) for r in manifest["registrations"]["routes"][1:]} == {
    "routing": (prefix + "/routing", routing), "application-mail": (prefix + "/application-mail", routing), "receiver": (prefix + "/receiver", routing)}
assert {"id": routing, "optional": True} in manifest["permissions"]["requests"]
assert [(c["id"], c["route"]) for c in manifest["capabilities"]["provided"] if "submission" in c["id"]] == [("org.fuzzypeanut.mail.submission", "application-mail")]
print("PASS Mail uses fp.mail.receiver 1.0.0 as published and offers sending, on routes with the optional permission for routing")
# PRD 0042: Compose email is a contribution to the Contacts point under the mailbox route permission.
assert manifest["registrations"]["contributions"] == [{"id": "compose-email",
    "point": "org.fuzzypeanut.contacts.contact-actions", "version": "1.0.0", "handler": "compose-email",
    "label": "Compose email", "order": 200, "permission": manifest["registrations"]["routes"][0]["permission"],
    "context": ["email", "displayName"]}], manifest["registrations"]
print("PASS Mail contributes Compose email to contacts contact-actions 1.0.0 with email and displayName only")
# The declared schema revision is the newest migration the binary applies (sqlx::migrate! embeds migrations/).
import os
latest = max(name.split("_", 1)[0] for name in os.listdir("/mail/migrations") if name.endswith(".sql"))
# The service suite checks the settings answers of Mail against these declarations (tests/mail.py, levels_conformance), as
# the administrative Gateway of the platform will against the signed ones. So its list has to be what the manifest declares.
fields = ("id", "levels", "type", "rule", "choices", "private", "referenceType", "perResource", "test")
expected = json.load(open("/mail/tests/settings-declared.json"))
assert [{name: setting[name] for name in fields if name in setting} for setting in manifest["settings"]] == expected, manifest["settings"]
print(f"PASS the manifest declares the {len(expected)} settings that the service suite checks the settings answers against")
# PRD 0067 B-4: the pages of the server and organization levels are made from the declaration and show its description.
described = {setting["id"]: setting["description"] for setting in manifest["settings"]}
assert "if no mail domain is set, they have no effect" in described["org.fuzzypeanut.mail.blocked-senders"] \
    and "If no mail domain is set at either level, those lists have no effect" in described["org.fuzzypeanut.mail.domains"], described
print("PASS the declarations of the blocked senders and the mail domains say that the lists have no effect without a mail domain")
declared = manifest["services"][0]["migration"]["targetRevision"]
assert declared == latest, f"package.py declares migration {declared}, the newest is {latest}"
print(f"PASS the manifest declares the newest migration, {latest}, as its target revision")
PY'
