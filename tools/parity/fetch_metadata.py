"""Download the pinned public release metadata named in parity/baseline.json and verify each file's SHA-256.

Usage: python -I fetch_metadata.py BASELINE OUTDIR. Only the files are saved; normalize.py extracts identifiers from them.

A server that is briefly unavailable (a 5xx answer, 429, a timeout or a dropped connection) is asked again a few times,
with a growing pause. Any other answer fails at once, and so does a file whose SHA-256 is not the pinned one: asking again
never changes what is accepted.
"""
import hashlib
import json
import pathlib
import sys
import time
import urllib.error
import urllib.request

ATTEMPTS = 5
PAUSES = (2, 5, 15, 30)


def temporary(error):
    """True for a failure that says nothing about the file: the server or the network was briefly unavailable."""
    if isinstance(error, urllib.error.HTTPError):
        return error.code == 429 or 500 <= error.code <= 599
    return isinstance(error, (urllib.error.URLError, TimeoutError, ConnectionError))


def fetch(url, opener=urllib.request.urlopen, sleep=time.sleep, log=sys.stderr):
    for attempt in range(ATTEMPTS):
        try:
            with opener(url, timeout=60) as response:
                return response.read()
        except Exception as error:  # noqa: BLE001 - re-raised unless it is a temporary failure
            if not temporary(error) or attempt == ATTEMPTS - 1:
                raise
            pause = PAUSES[attempt]
            print(f"{url}: {error}; attempt {attempt + 1} of {ATTEMPTS}, asking again in {pause} s", file=log)
            sleep(pause)
    raise AssertionError("unreachable")


def main(baseline_path, outdir):
    baseline = json.loads(pathlib.Path(baseline_path).read_text())
    out = pathlib.Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    for entry in baseline["public_metadata"]:
        body = fetch(entry["url"])
        digest = hashlib.sha256(body).hexdigest()
        if digest != entry["sha256"]:
            sys.exit(f"{entry['id']}: sha256 {digest} does not match the pinned {entry['sha256']}")
        (out / f"{entry['id']}.txt").write_bytes(body)


if __name__ == "__main__":
    main(*sys.argv[1:])
