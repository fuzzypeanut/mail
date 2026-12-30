"""Successful answers of the service against the response schemas of mail.openapi.json (tests/openapi.sh).

Arguments: mail.openapi.json and the answers that a service phase recorded, each with its operation and status.
"""
import json
import sys
from jsonschema import Draft202012Validator

BASE = "/api/v1/plugins/org.fuzzypeanut.mail"
document = json.load(open(sys.argv[1]))
records = json.load(open(sys.argv[2]))
assert records, "the service phase recorded no answer"
for record in records:
    method, path, status = record["method"], record["path"], record["status"]
    assert "schema" in document["paths"][BASE + path][method]["responses"][str(status)]["content"]["application/json"], (method, path, status)
    pointer = "#/paths/" + (BASE + path).replace("~", "~0").replace("/", "~1") + f"/{method}/responses/{status}/content/application~1json/schema"
    errors = [error.message[:200] for error in Draft202012Validator({**document, "$ref": pointer}).iter_errors(record["body"])]
    assert not errors, f"the service's answer to {method.upper()} {path} is not valid for its own {status} schema: {json.dumps(record['body'])}: {errors}"
print(f"PASS {len(records)} answers of {len({(r['method'], r['path']) for r in records})} operations are valid for their schemas in mail.openapi.json")
