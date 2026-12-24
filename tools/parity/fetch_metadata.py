"""Download the pinned public release metadata named in parity/baseline.json and verify each file's SHA-256.

Usage: python -I fetch_metadata.py BASELINE OUTDIR. Only the files are saved; normalize.py extracts identifiers from them.
"""
import hashlib
import json
import pathlib
import sys
import urllib.request


def main(baseline_path, outdir):
    baseline = json.loads(pathlib.Path(baseline_path).read_text())
    out = pathlib.Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    for entry in baseline["public_metadata"]:
        with urllib.request.urlopen(entry["url"], timeout=60) as response:
            body = response.read()
        digest = hashlib.sha256(body).hexdigest()
        if digest != entry["sha256"]:
            sys.exit(f"{entry['id']}: sha256 {digest} does not match the pinned {entry['sha256']}")
        (out / f"{entry['id']}.txt").write_bytes(body)


if __name__ == "__main__":
    main(*sys.argv[1:])
