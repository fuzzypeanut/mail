"""Conflict answers of the service against the response schemas of mail.openapi.json (tests/openapi.sh).

Arguments: mail.openapi.json and the answers that the service phase openapi_conflicts recorded, each with its operation.
Every recorded answer has to be valid for the 409 schema of its own operation. A settings v1 conflict has an exact shape:
the same answer without one of its members, or with one more, has to be invalid, so that a client generated from the
document can rely on the range or the confirmation being there.
"""
import json
import sys
from jsonschema import Draft202012Validator

BASE = "/api/v1/plugins/org.fuzzypeanut.mail"
EXACT = {"STALE_REVISION": {"code"}, "REQUEST_ID_REUSED": {"code"}, "LIMIT_CONFLICT": {"code", "min", "max"},
         "LIMIT_CONFIRMATION_REQUIRED": {"code", "confirmation", "organizations"}}
# What the phase has to have recorded: nothing here passes because an answer is missing.
EXPECTED = {("post", "/accounts", "LIMIT_CONFLICT"), ("post", "/accounts", "ACCOUNT_EXISTS"), ("put", "/accounts", "LIMIT_CONFLICT"),
            ("put", "/settings/server", "STALE_REVISION"), ("put", "/settings/server", "REQUEST_ID_REUSED"),
            ("put", "/settings/server", "LIMIT_CONFIRMATION_REQUIRED"),
            ("put", "/settings/organization", "STALE_REVISION"), ("put", "/settings/organization", "REQUEST_ID_REUSED"),
            ("put", "/settings/organization", "LIMIT_CONFLICT"),
            ("put", "/settings/personal", "STALE_REVISION"), ("put", "/settings/personal", "REQUEST_ID_REUSED")}

document = json.load(open(sys.argv[1]))
records = json.load(open(sys.argv[2]))

def schema_of(method, path, status):
    """A validator for the response schema of one operation and status, with the document's own references."""
    assert "schema" in document["paths"][BASE + path][method]["responses"][str(status)]["content"]["application/json"], (method, path, status)
    pointer = "#/paths/" + (BASE + path).replace("~", "~0").replace("/", "~1") + f"/{method}/responses/{status}/content/application~1json/schema"
    return Draft202012Validator({**document, "$ref": pointer})

def valid(method, path, status, body):
    return not list(schema_of(method, path, status).iter_errors(body))

seen = {(record["method"], record["path"], record["body"].get("code")) for record in records}
assert seen == EXPECTED, f"recorded answers: {sorted(seen ^ EXPECTED)} differ from what is expected"
refused = 0
for record in records:
    method, path, status, body = record["method"], record["path"], record["status"], record["body"]
    assert status == 409, record
    errors = [error.message[:200] for error in schema_of(method, path, status).iter_errors(body)]
    assert not errors, f"the service's answer to {method.upper()} {path} is not valid for its own {status} schema: {json.dumps(body)}: {errors}"
    code = body["code"]
    if code not in EXACT:
        continue
    assert set(body) == EXACT[code], record
    malformed = [{name: value for name, value in body.items() if name != left_out} for left_out in body if left_out != "code"]
    malformed += [{"code": code}, {**body, "message": "more"}, {name: value for name, value in body.items() if name != "code"}]
    for wrong in malformed:
        if wrong == body:
            continue
        assert not valid(method, path, status, wrong), f"the {status} schema of {method.upper()} {path} accepts a malformed answer: {json.dumps(wrong)}"
        refused += 1
# The limit conflict of the account operations, spelled out: each bound is required, and nothing else is allowed.
for method in ("post", "put"):
    for wrong in ({"code": "LIMIT_CONFLICT", "max": 20}, {"code": "LIMIT_CONFLICT", "min": None}, {"code": "LIMIT_CONFLICT"},
                  {"code": "LIMIT_CONFLICT", "min": None, "max": 20, "organizations": ["org-first"]},
                  {"code": "LIMIT_CONFLICT", "message": "Too long.", "requestId": "0f8fad5b-d9cb-469f-a165-70867728950e"}):
        assert not valid(method, "/accounts", 409, wrong), f"the 409 schema of {method.upper()} /accounts accepts {json.dumps(wrong)}"
    assert valid(method, "/accounts", 409, {"code": "LIMIT_CONFLICT", "min": None, "max": 20})
# The organization and personal routes never answer with the server's confirmation shape.
confirmation = next(record["body"] for record in records if record["body"]["code"] == "LIMIT_CONFIRMATION_REQUIRED")
for path in ("/settings/organization", "/settings/personal"):
    assert not valid("put", path, 409, confirmation), path
print(f"PASS {len(records)} conflict answers of the service, to creating and updating an account and to the three settings writes, are valid for the"
      f" 409 schema of their own operation in mail.openapi.json; {refused} malformed variants of them are not, among them a limit conflict"
      " without its minimum, without its maximum, without both and with one more member; an ordinary conflict (ACCOUNT_EXISTS) is valid")
