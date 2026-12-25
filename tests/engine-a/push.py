"""Pushes the image a test run built to the registry inside its test network, and prints the digest the registry
holds it under (PRD 0093, engine image lock: "CI pushes the image to a registry inside the test network and writes
its digest to the run's image record").

The image comes as the archive "docker save" writes with the containerd image store, which is an OCI image layout
holding one image manifest, in the OCI form (classic builder) or the Docker form (BuildKit without attestations).
The manifest is sent byte for byte, so the registry's digest is the digest of the image the Docker engine built.
The registry is named by a host name of one label, which no resolver outside the test network knows. Nothing here
can reach another registry. Standard library only.

usage: python -I push.py ARCHIVE.tar REGISTRY_HOST:PORT REPOSITORY TAG
"""
import hashlib, http.client, json, sys, tarfile, urllib.parse

IMAGE_MANIFESTS = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
archive, registry, repository, tag = sys.argv[1:5]
host = registry.split(":")[0]
if "." in host or not host:
    sys.exit("FAIL the registry %r is not a one-label host name inside the test network" % registry)


def request(method, path, body=None, headers=None):
    connection = http.client.HTTPConnection(registry, timeout=120)
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response, data


with tarfile.open(archive) as tar:
    def blob(digest):
        algorithm, value = digest.split(":")
        data = tar.extractfile("blobs/%s/%s" % (algorithm, value)).read()
        if algorithm != "sha256" or hashlib.sha256(data).hexdigest() != value:
            sys.exit("FAIL the archive's blob %s does not have that digest" % digest)
        return data

    index = json.load(tar.extractfile("index.json"))
    manifests = index.get("manifests", [])
    # Exactly one image manifest. Its form depends on the builder: the classic builder writes the OCI form, BuildKit
    # without attestations the Docker form. Both are a single image. An index (several images, or an image beside an
    # attestation, which is what BuildKit writes by default) is refused, as is anything else.
    if len(manifests) != 1:
        sys.exit("FAIL the archive must hold exactly one image manifest, and holds %d entries" % len(manifests))
    if manifests[0].get("mediaType") not in IMAGE_MANIFESTS:
        sys.exit("FAIL the archive must hold exactly one image manifest, not an index of several or an attestation: found %s"
                 % manifests[0].get("mediaType"))
    digest = manifests[0]["digest"]
    manifest_bytes = blob(digest)
    manifest = json.loads(manifest_bytes)
    if manifest.get("mediaType", manifests[0]["mediaType"]) != manifests[0]["mediaType"] or "manifests" in manifest \
            or not isinstance(manifest.get("config"), dict) or not isinstance(manifest.get("layers"), list):
        sys.exit("FAIL the archive's manifest is not a single image")
    config = json.loads(blob(manifest["config"]["digest"]))
    if (config.get("os"), config.get("architecture")) != ("linux", "amd64"):
        sys.exit("FAIL the image is %s/%s, not linux/amd64" % (config.get("os"), config.get("architecture")))
    for entry in [manifest["config"]] + manifest["layers"]:
        response, _ = request("HEAD", "/v2/%s/blobs/%s" % (repository, entry["digest"]))
        if response.status == 200:
            continue
        response, _ = request("POST", "/v2/%s/blobs/uploads/" % repository)
        if response.status != 202:
            sys.exit("FAIL the registry did not open an upload: %d" % response.status)
        location = urllib.parse.urlsplit(response.getheader("Location"))
        if location.netloc not in ("", registry):
            sys.exit("FAIL the registry sent the upload elsewhere: %s" % location.netloc)
        path = location.path + "?" + (location.query + "&" if location.query else "") + "digest=" + urllib.parse.quote(entry["digest"], safe="")
        response, data = request("PUT", path, body=blob(entry["digest"]), headers={"Content-Type": "application/octet-stream"})
        if response.status != 201:
            sys.exit("FAIL the registry refused the blob %s: %d %s" % (entry["digest"], response.status, data[:200]))
    response, data = request("PUT", "/v2/%s/manifests/%s" % (repository, tag), body=manifest_bytes,
                             headers={"Content-Type": manifests[0]["mediaType"]})
    if response.status != 201:
        sys.exit("FAIL the registry refused the manifest: %d %s" % (response.status, data[:200]))
    if response.getheader("Docker-Content-Digest") != digest:
        sys.exit("FAIL the registry holds the manifest as %s, the engine built %s" % (response.getheader("Docker-Content-Digest"), digest))
    # Read back by digest: what the registry serves under it is exactly the manifest that was built.
    response, data = request("GET", "/v2/%s/manifests/%s" % (repository, digest), headers={"Accept": manifests[0]["mediaType"]})
    if response.status != 200 or data != manifest_bytes:
        sys.exit("FAIL the registry does not serve the pushed manifest under %s" % digest)
    print(digest)
