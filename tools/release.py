"""Release helpers: Mail's signed package, the OCI image index and the signed source index. Python standard library
plus openssl.

Run through tools/release.sh, in the pinned Python container. The formats are the platform's:
PRD 0040 (a two-platform OCI index with BuildKit SBOM and provenance attestations, notice and Trivy referrers;
during the pre-1.0 ARM64 pause, fuzzypeanut/fuzzypeanut#246, an explicit --architectures amd64 makes it AMD64 only)
and the source index v1 of PRD 0031 (contracts/sources/v1.md), signed like plugin manifests: Ed25519 over the
RFC 8785 (JCS) canonical bytes with only integrity.signature omitted, base64url without padding.

  package --image REPO@sha256:... --frontend MAIN_JS --version X.Y.Z --key KEY --key-id ID --layout DIR --out DIR
      Sign Mail's manifest with ./package.py, the packager the platform's installer also runs, and write the package:
      DIR/manifest.json plus every file it names at its path (/main.js and the OpenAPI contracts). The image index
      named by --image must be in the OCI layout --layout (release.sh stage merges it there).
  verify --package DIR --public-key PUB
      Recompute every file digest and verify the manifest signature, as the Registry does at admission.
  --architectures amd64,arm64|amd64   (before the command; default amd64,arm64)
      The platforms a release must hold, exactly: merge, referrers, source and mirrored refuse a missing platform and
      an extra one. `amd64` is the temporary scope of fuzzypeanut/fuzzypeanut#246 and is accepted only for a
      pre-1.0 development version, 0.Y.Z-dev.N; any other value fails. With --rehearsal, which only the dry run of
      release.sh passes, it is accepted for the dry run's 1.0.0-dryrun.N instead, a version that is never published.
  merge AMD64_ARCHIVE [ARM64_ARCHIVE] LAYOUT TAG
      Combine the single-platform OCI archives of `release.sh image`, one per required architecture, into one OCI
      image layout whose index lists each platform with its SBOM and provenance attestations, tagged TAG. Prints the
      index digest.
  referrers [--missing] DISCOVERED
      Check `oras discover --format json` output: per platform, one notice bundle and one Trivy report. With
      --missing, print each one that is absent as "ARTIFACT_TYPE ARCH" instead.
  source --site DIR --package DIR --layout DIR --serial N --index-key KEY [--previous DIR] [--name NAME]
         [--days N] [--host HOST]...
      Write the source tree a publisher hosts: DIR/index.json, signed with the index key, listing the new version
      (the signed package in --package, its image in --layout) after every version of --previous, a verified copy of
      the earlier tree, and DIR/blobs/sha256/<hex> holding every package file the index lists. A plugin keeps its
      newest 32 versions. Image blobs stay in the registry; `release.sh mirror` adds them for an offline copy.
  mirrored --site DIR --layout DIR
      Check the offline copy `release.sh mirror` made: DIR/blobs/sha256 holds the staged image index, which lists
      exactly the required platforms, and every manifest, attestation, configuration and layer under it, each
      matching its digest; and the source index lists that image with the same platforms.
  resign --site DIR --previous DIR --serial N --index-key KEY [--days N]
      Re-sign the previous tree with a new serial and expiry, changing nothing else.
  fetch URL DIR
      Download the tree published at URL (index.json and the package files of every version it lists) into DIR.
      Prints nothing and leaves DIR absent when URL serves no index.json yet (the first release).
"""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ARCHITECTURES = ("amd64", "arm64")
# fuzzypeanut/fuzzypeanut#246: ARM64 builds are paused until stable 1.0. The default stays both architectures; only
# an explicit scope narrows a release to AMD64, and only for a pre-1.0 development version, so a partial build can
# never narrow a release by itself. After 1.0, delete the "amd64" scope and DEVELOPMENT.
SCOPES = {"amd64,arm64": ARCHITECTURES, "amd64": ("amd64",)}
DEVELOPMENT = re.compile(r"0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-dev\.(0|[1-9][0-9]*)")
# The dry run's versions, accepted only with --rehearsal, which release.sh passes inside its dry run alone.
REHEARSAL = re.compile(r"1\.0\.0-dryrun\.(0|[1-9][0-9]*)")
INDEX = "application/vnd.oci.image.index.v1+json"
NOTICES_TYPE = "application/vnd.fuzzypeanut.notices.v1+tar"
TRIVY_TYPE = "application/vnd.fuzzypeanut.trivy.v1+json"
PLATFORM = "org.fuzzypeanut.platform"
VERSIONS = 32
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def fail(message):
    sys.exit(f"ERROR: {message}")


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def canonical(document: dict) -> bytes:
    """RFC 8785 canonical JSON. Python's sorted, compact, non-ASCII-preserving output equals JCS when every key is
    ASCII and every number is an integer, which this function enforces."""
    def check(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if not key.isascii():
                    fail(f"key {key!r} is not ASCII")
                check(item)
        elif isinstance(value, list):
            for item in value:
                check(item)
        elif isinstance(value, float):
            fail("numbers must be integers")
    unsigned = json.loads(json.dumps(document))
    unsigned["integrity"].pop("signature", None)
    check(unsigned)
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def openssl(*args, data: bytes | None = None) -> bytes:
    return subprocess.run(["openssl", *map(str, args)], input=data, check=True, capture_output=True).stdout


def blob(layout, descriptor):
    content = (Path(layout) / "blobs" / "sha256" / descriptor["digest"].removeprefix("sha256:")).read_bytes()
    if len(content) != descriptor["size"] or digest(content) != descriptor["digest"]:
        fail(f"OCI descriptor {descriptor['digest']} does not match its bytes")
    return content


def scope(value, version=None, rehearsal=False):
    """The architectures a release must hold, exactly. The reduced scope needs a pre-1.0 development version, or
    in a rehearsal the dry run's version."""
    if value not in SCOPES:
        fail("the architectures must be amd64 or amd64,arm64 (FP_RELEASE_ARCHITECTURES)")
    if version is not None and SCOPES[value] != ARCHITECTURES and not (
            REHEARSAL if rehearsal else DEVELOPMENT).fullmatch(version):
        fail(f"version {version} is not a pre-1.0 development release, so it needs both architectures "
             "(fuzzypeanut/fuzzypeanut#246)")
    return SCOPES[value]


def linux_platforms(children, architectures, where):
    """The digest of each linux platform among an index's children, which must be exactly the architectures."""
    images = [(child["platform"].get("architecture"), child["digest"]) for child in children
              if child.get("platform", {}).get("os") == "linux"]
    if sorted(str(arch) for arch, _ in images) != sorted(architectures):
        fail(f"{where}: expected exactly the platforms {', '.join('linux/' + a for a in architectures)}, found "
             f"{', '.join(sorted('linux/' + str(arch) for arch, _ in images)) or 'none'}")
    return dict(images)


def platform_children(layout, archive, arch):
    with tarfile.open(archive) as source:
        top = json.loads(source.extractfile("index.json").read())
        for member in source.getmembers():
            if member.isfile() and member.name.startswith("blobs/sha256/"):
                target = layout / member.name
                if not target.exists():
                    target.write_bytes(source.extractfile(member).read())
    wrapped, = top["manifests"]
    if wrapped["mediaType"] != INDEX:
        fail(f"{arch}: expected the BuildKit image index with attestations")
    children = json.loads(blob(layout, wrapped))["manifests"]
    images = [c for c in children if c.get("platform", {}).get("os") == "linux"]
    if len(images) != 1 or images[0]["platform"].get("architecture") != arch:
        fail(f"{arch}: expected exactly one linux/{arch} image")
    predicates = set()
    for child in children:
        annotations = child.get("annotations", {})
        if (annotations.get("vnd.docker.reference.type") == "attestation-manifest"
                and annotations.get("vnd.docker.reference.digest") == images[0]["digest"]):
            predicates |= {layer.get("annotations", {}).get("in-toto.io/predicate-type")
                           for layer in json.loads(blob(layout, child))["layers"]}
    if "https://spdx.dev/Document" not in predicates or not any(
            str(p).startswith("https://slsa.dev/provenance/") for p in predicates):
        fail(f"{arch}: SBOM or provenance attestation missing")
    if len(children) != 2:
        fail(f"{arch}: expected one image and its attestation manifest")
    return children


def merge(args):
    architectures = scope(args.architectures, args.tag, args.rehearsal)
    if len(args.archives) != len(architectures):
        fail(f"merge needs exactly one archive for each of {', '.join(architectures)}, got {len(args.archives)}")
    layout = Path(args.layout)
    (layout / "blobs" / "sha256").mkdir(parents=True)
    children = []
    for arch, archive in zip(architectures, args.archives, strict=True):
        children += platform_children(layout, archive, arch)
    linux_platforms(children, architectures, "the merged index")
    content = json.dumps({"schemaVersion": 2, "mediaType": INDEX, "manifests": children,
                          "annotations": {"org.opencontainers.image.version": args.tag}},
                         separators=(",", ":")).encode()
    index = digest(content)
    (layout / "blobs" / "sha256" / index.removeprefix("sha256:")).write_bytes(content)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (layout / "index.json").write_text(json.dumps({
        "schemaVersion": 2, "mediaType": INDEX,
        "manifests": [{"mediaType": INDEX, "digest": index, "size": len(content),
                       "annotations": {"org.opencontainers.image.ref.name": args.tag}}]}))
    print(index)


def referrers(args):
    found = json.loads(Path(args.discovered).read_text()).get("referrers") or []
    seen = sorted((r.get("artifactType"), r.get("annotations", {}).get(PLATFORM)) for r in found)
    expected = sorted((kind, f"linux/{arch}") for kind in (NOTICES_TYPE, TRIVY_TYPE)
                      for arch in scope(args.architectures))
    if args.missing:
        for kind, platform in expected:
            if (kind, platform) not in seen:
                print(kind, platform.removeprefix("linux/"))
        return
    if seen != expected:
        fail(f"expected referrers {expected}, found {seen}")


def named(node):
    """Every (path, digest) a manifest names, as the Registry collects them."""
    if isinstance(node, list):
        return [found for item in node for found in named(item)]
    if isinstance(node, dict):
        path, wanted = node.get("path"), node.get("digest")
        found = [(path, wanted)] if isinstance(path, str) and isinstance(wanted, str) else []
        return found + [item for value in node.values() for item in named(value)]
    return []


def references(node):
    """Every blob a manifest names by {path, digest}."""
    return [wanted for _, wanted in named(node)]


def public_key(key):
    return b64url(openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:])


def stored(site, wanted):
    path = Path(site) / "blobs" / "sha256" / wanted.removeprefix("sha256:")
    if not path.is_file() or digest(path.read_bytes()) != wanted:
        fail(f"{wanted} is missing from the source tree or does not match its digest")
    return path


def store(site, content):
    directory = Path(site) / "blobs" / "sha256"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / digest(content).removeprefix("sha256:")).write_bytes(content)
    return {"digest": digest(content), "size": len(content)}


def version_blobs(site, version):
    """The package files of one listed version: its manifest, every file it names and its frontend assets."""
    manifest = stored(site, version["manifest"]["digest"]).read_bytes()
    return [version["manifest"]["digest"], *references(json.loads(manifest)),
            *(asset["digest"] for asset in version["frontend"])]


def verified(previous, index_key):
    """The earlier tree's index, whose signature must verify with this index key."""
    document = json.loads((Path(previous) / "index.json").read_text(encoding="utf-8"))
    if document["signingKey"]["publicKey"] != public_key(index_key):
        fail("the published index was signed with another index key; see README, Rotating keys")
    signature = document["integrity"]["signature"]
    with tempfile.TemporaryDirectory() as work:
        Path(work, "payload").write_bytes(canonical(document))
        Path(work, "signature").write_bytes(base64.urlsafe_b64decode(signature + "=="))
        Path(work, "public.pem").write_bytes(openssl("pkey", "-in", index_key, "-pubout"))
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", Path(work, "public.pem"),
                "-in", Path(work, "payload"), "-sigfile", Path(work, "signature"))
    return document


def sign(document, index_key, site, serial, days):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    document["source"].update(serial=serial, generatedAt=now.strftime(STAMP),
                              expiresAt=(now + timedelta(days=days)).strftime(STAMP))
    document["signingKey"]["publicKey"] = public_key(index_key)
    document["integrity"] = {}
    with tempfile.NamedTemporaryFile() as payload:
        payload.write(canonical(document))
        payload.flush()
        signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", index_key, "-in", payload.name)
    document["integrity"]["signature"] = b64url(signature)
    (Path(site) / "index.json").write_text(json.dumps(document, ensure_ascii=False, separators=(",", ":")),
                                           encoding="utf-8")
    print(f"PASS signed the source index: serial {serial}, "
          f"{sum(len(plugin['versions']) for plugin in document['plugins'])} versions, expires in {days} days")


def carried(previous, index_key, site, serial):
    """The previous tree's index and package files, copied into site; its serial must be lower than serial."""
    document = verified(previous, index_key)
    if serial <= document["source"]["serial"]:
        fail(f"serial {serial} does not exceed the published serial {document['source']['serial']}")
    for plugin in document["plugins"]:
        for version in plugin["versions"]:
            if not version["revoked"]:
                for wanted in version_blobs(previous, version):
                    store(site, stored(previous, wanted).read_bytes())
    return document


def source(args):
    site = Path(args.site)
    if site.exists():
        fail(f"{site} already exists")
    site.mkdir(parents=True)
    package = Path(args.package)
    manifest_bytes = (package / "manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    architectures = scope(args.architectures, manifest["version"], args.rehearsal)
    if args.previous:
        document = carried(args.previous, args.index_key, site, args.serial)
    else:
        document = {"schemaVersion": "1.0.0", "source": {"name": args.name},
                    "signingKey": {"keyId": manifest["publisher"] + ".index"}, "hosts": [], "plugins": [],
                    "integrity": {}}
    document["hosts"] = sorted(set(args.host))
    if len(manifest["services"]) != 1:
        fail("one service image per plugin; extend release.py when you add services")
    service = manifest["services"][0]
    layout = Path(args.layout)
    top, = json.loads((layout / "index.json").read_text())["manifests"]
    if top["digest"] != service["image"]["digest"]:
        fail("the manifest does not name the staged image index")
    platforms = linux_platforms(json.loads(blob(layout, top))["manifests"], architectures, "the staged image index")
    entry = {"version": manifest["version"], "manifest": store(site, manifest_bytes), "revoked": False,
             "images": [{"service": service["id"], "repository": service["image"]["repository"],
                         "index": {"digest": top["digest"], "size": top["size"]}, "platforms": platforms}],
             "frontend": []}
    for wanted in references(manifest):
        path = next((path for path in package.rglob("*") if path.is_file() and digest(path.read_bytes()) == wanted),
                    None)
        if path is None:
            fail(f"the package holds no file with digest {wanted}")
        store(site, path.read_bytes())
    for asset in manifest.get("frontend", {}).get("assets", []):
        entry["frontend"].append({"path": asset["path"], "digest": asset["digest"],
                                  "size": stored(site, asset["digest"]).stat().st_size})
    plugin = next((plugin for plugin in document["plugins"] if plugin["id"] == manifest["id"]), None)
    if plugin is None:
        plugin = {"id": manifest["id"], "publisher": manifest["publisher"], "name": manifest["name"], "versions": []}
        document["plugins"].append(plugin)
    if any(listed["version"] == manifest["version"] for listed in plugin["versions"]):
        fail(f"version {manifest['version']} is already published; a version is never reused")
    plugin["name"] = manifest["name"]
    plugin["versions"] = (plugin["versions"] + [entry])[-VERSIONS:]
    document["plugins"].sort(key=lambda item: item["id"])
    sign(document, args.index_key, site, args.serial, args.days)


def mirrored(args):
    site, layout = Path(args.site), Path(args.layout)
    top, = json.loads((layout / "index.json").read_text())["manifests"]
    entries = [(version, image) for plugin in json.loads((site / "index.json").read_text())["plugins"]
               for version in plugin["versions"] for image in version["images"]
               if image["index"]["digest"] == top["digest"]]
    if not entries:
        fail("the source index does not list the staged image index")
    architectures = scope(args.architectures)
    for version, _ in entries:
        scope(args.architectures, version["version"], args.rehearsal)

    def held(descriptor):
        stored(site, descriptor["digest"])
        return blob(site, descriptor)
    children = json.loads(held(top))["manifests"]
    platforms = linux_platforms(children, architectures, "the offline copy")
    for _, image in entries:
        if image["platforms"] != platforms:
            fail("the source index and the offline copy name different platforms")
    count = 1
    for child in children:
        manifest = json.loads(held(child))
        for descriptor in [manifest["config"], *manifest["layers"]]:
            held(descriptor)
        count += 2 + len(manifest["layers"])
    print(f"PASS the offline copy holds {', '.join('linux/' + a for a in architectures)}: {count} blobs match")


def resign(args):
    site = Path(args.site)
    if site.exists():
        fail(f"{site} already exists")
    site.mkdir(parents=True)
    sign(carried(args.previous, args.index_key, site, args.serial), args.index_key, site, args.serial, args.days)


def fetch(args):
    base = args.url if args.url.endswith("/") else args.url + "/"
    if not base.startswith("https://"):
        fail("the source URL must be https://")

    def get(path):
        with urllib.request.urlopen(base + path, timeout=60) as response:
            return response.read()
    try:
        index = get("index.json")
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return
        raise
    target = Path(args.dir)
    target.mkdir(parents=True)
    (target / "index.json").write_bytes(index)
    for plugin in json.loads(index)["plugins"]:
        for version in plugin["versions"]:
            if version["revoked"]:
                continue
            wanted = [version["manifest"]["digest"]]
            store(target, get("blobs/sha256/" + wanted[0].removeprefix("sha256:")))
            for item in version_blobs(target, version)[1:]:
                content = get("blobs/sha256/" + item.removeprefix("sha256:"))
                if digest(content) != item:
                    fail(f"{base} serves {item} with other content")
                store(target, content)


# Mail's publisher and namespace, fixed in package.py.
PUBLISHER = "org.fuzzypeanut"


def package(args):
    repository, _, image = args.image.partition("@")
    if not repository or len(image) != 71 or not image.startswith("sha256:"):
        fail("--image must be REPOSITORY@sha256:<64 hex>, a digest reference, never a tag")
    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    public = openssl("pkey", "-in", args.key, "-pubout", "-outform", "DER")[-32:]
    with tempfile.TemporaryDirectory(dir=out.parent) as work:
        work = Path(work)
        for name in ("operator", "ca", "packages"):
            (work / name).mkdir()
        # package.py signs only for an exact image index staged next to the package files, with a publisher key
        # that its trust file lists; here that is the release key itself, and verify checks the result.
        shutil.copyfile(Path(args.layout) / "blobs" / "sha256" / image.removeprefix("sha256:"),
                        work / "packages" / image.removeprefix("sha256:"))
        (work / "trust.json").write_text(json.dumps({args.key_id: {
            "publisher": PUBLISHER, "namespace": PUBLISHER, "status": "active", "public_key": b64url(public)}}))
        subprocess.run([sys.executable, "-B", ROOT / "package.py", work, args.image, args.frontend, work / "trust.json",
                        args.version], check=True, stdout=subprocess.DEVNULL,
                       env={**os.environ, "FP_PUBLISHER_KEY": args.key, "FP_PUBLISHER_KEY_ID": args.key_id})
        manifest = (work / "operator" / "mail-manifest.json").read_bytes()
        for path, wanted in named(json.loads(manifest)):
            target = out / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(work / "packages" / wanted.removeprefix("sha256:"), target)
    (out / "manifest.json").write_bytes(manifest)
    document = json.loads(manifest)
    if document["version"] != args.version or document["services"][0]["image"]["digest"] != image:
        fail("package.py did not sign this version and image")
    print(f"PASS packaged {document['id']} {document['version']} as {digest(canonical(document))} in {out}")


def verify(args):
    out = Path(args.package)
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    files = named(manifest)
    for path, wanted in files:
        target = out / path.lstrip("/")
        if not target.is_file() or digest(target.read_bytes()) != wanted:
            fail(f"{path} is missing or does not match its digest")
    for service in manifest.get("services", []):
        image = service["image"]["digest"]
        if len(image) != 71 or not image.startswith("sha256:") or set(image[7:]) == {"0"}:
            fail(f"service {service['id']} has no real image digest")
    signature = base64.urlsafe_b64decode(manifest["integrity"]["signature"] + "==")
    with tempfile.TemporaryDirectory() as work:
        payload, sigfile = Path(work, "payload"), Path(work, "signature")
        payload.write_bytes(canonical(manifest))
        sigfile.write_bytes(signature)
        result = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", args.public_key,
                                 "-in", payload, "-sigfile", sigfile], capture_output=True)
    if result.returncode != 0 or len(signature) != 64:
        fail("the manifest signature does not verify with this public key")
    print(f"PASS verified {manifest['id']} {manifest['version']}: signature and {len(files)} file digests")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--architectures", default="amd64,arm64",
                        help="the platforms the release must hold, exactly: amd64,arm64 (default) or amd64")
    parser.add_argument("--rehearsal", action="store_true",
                        help="the dry run: with the amd64 scope, accept its 1.0.0-dryrun.N instead of 0.Y.Z-dev.N")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("package")
    for name in ("--image", "--frontend", "--version", "--key", "--key-id", "--layout", "--out"):
        command.add_argument(name, required=True)
    command = commands.add_parser("verify")
    command.add_argument("--package", required=True)
    command.add_argument("--public-key", required=True)
    command = commands.add_parser("merge")
    command.add_argument("archives", nargs="+", metavar="ARCHIVE")
    for name in ("layout", "tag"):
        command.add_argument(name)
    command = commands.add_parser("referrers")
    command.add_argument("--missing", action="store_true", help="print the missing referrers instead of checking")
    command.add_argument("discovered")
    for name in ("source", "resign"):
        command = commands.add_parser(name)
        command.add_argument("--site", required=True)
        command.add_argument("--serial", required=True, type=int)
        command.add_argument("--index-key", required=True)
        command.add_argument("--days", type=int, default=30)
        if name == "source":
            command.add_argument("--package", required=True)
            command.add_argument("--layout", required=True)
            command.add_argument("--previous")
            command.add_argument("--name", default="plugin")
            command.add_argument("--host", action="append", default=[])
        else:
            command.add_argument("--previous", required=True)
    command = commands.add_parser("mirrored")
    command.add_argument("--site", required=True)
    command.add_argument("--layout", required=True)
    command = commands.add_parser("fetch")
    command.add_argument("url")
    command.add_argument("dir")
    args = parser.parse_args()
    {"package": package, "verify": verify, "merge": merge, "referrers": referrers, "source": source, "resign": resign,
     "mirrored": mirrored, "fetch": fetch}[args.command](args)


if __name__ == "__main__":
    main()
