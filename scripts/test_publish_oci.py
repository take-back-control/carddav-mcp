#!/usr/bin/env python3
"""Exercise publish_oci.sh against a disposable localhost registry.

Requires docker and regctl on PATH, plus an attested OCI layout from a build.
No production registry write is made. The fixture must include SPDX and SLSA.
Run: python3 scripts/test_publish_oci.py --layout /path/to/oci --digest sha256:...
"""

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import urllib.request

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--layout", required=True)
parser.add_argument("--digest", required=True)
args = parser.parse_args()
layout = str(pathlib.Path(args.layout).resolve())
digest = args.digest
reg = shutil.which("regctl")
assert reg, "regctl must be on PATH"
assert (
    hashlib.sha256(pathlib.Path(reg).read_bytes()).hexdigest()
    == "3737fbbdd791e04e7a831640b681f3397a376498e80e2ad9b1b2d27296f239bc"
), "use the CI-pinned regctl binary"
helper = str(pathlib.Path(__file__).with_name("publish_oci.sh"))
private = tempfile.TemporaryDirectory(prefix="oci-publish-test-")
out = pathlib.Path(private.name)
env = os.environ | {"REGCTL_CONFIG": str(out / "regctl-config.json")}
cid = subprocess.check_output(
    [
        "docker",
        "run",
        "-d",
        "--rm",
        "--read-only",
        "--tmpfs",
        "/var/lib/registry:rw,size=128m",
        "-e",
        "REGISTRY_STORAGE_DELETE_ENABLED=true",
        "-p",
        "127.0.0.1::5000",
        "registry:2.8.3@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373",
    ],
    text=True,
).strip()


def run(args, ok=True):
    p = subprocess.run(args, text=True, capture_output=True, env=env)
    if ok and p.returncode:
        raise RuntimeError(p.stderr)
    return p


try:
    info = json.loads(subprocess.check_output(["docker", "inspect", cid]))[0]
    port = info["NetworkSettings"]["Ports"]["5000/tcp"][0]["HostPort"]
    host = "localhost:" + port
    repo = host + "/test/image"
    run([str(reg), "registry", "set", host, "--tls", "disabled"])
    run(
        [
            str(reg),
            "image",
            "copy",
            "--force-recursive",
            "ocidir://" + layout + "@" + digest,
            repo + ":seed",
        ]
    )
    first = run(["bash", helper, layout, digest, repo, "v0.0.1"])
    assert "Published scanned OCI" in first.stdout
    replay = run(["bash", helper, layout, digest, repo, "v0.0.1"])
    # Verify every descriptor, image config/layer and both in-index attestations by raw bytes.
    seen = set()
    types = []

    def verify(d, kind):
        if d in seen:
            return
        seen.add(d)
        local = pathlib.Path(layout, "blobs", "sha256", d.split(":")[1]).read_bytes()
        request = urllib.request.Request(
            "http://" + host + "/v2/test/image/" + kind + "/" + d,
            headers={
                "Accept": "application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json"
            },
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            remote = response.read()
        assert remote == local and hashlib.sha256(remote).hexdigest() == d.split(":")[1]
        if kind == "manifests":
            m = json.loads(local)
            for x in m.get("manifests", []):
                verify(x["digest"], "manifests")
            if "config" in m:
                verify(m["config"]["digest"], "blobs")
            for x in m.get("layers", []):
                verify(x["digest"], "blobs")
                if x.get("annotations", {}).get("in-toto.io/predicate-type"):
                    types.append(x["annotations"]["in-toto.io/predicate-type"])

    verify(digest, "manifests")
    assert any("spdx" in x for x in types) and any("slsa" in x for x in types)
    # Existing different release tag must fail before changing release/latest.
    index = json.loads(
        pathlib.Path(layout, "blobs", "sha256", digest.split(":")[1]).read_text()
    )
    other = index["manifests"][0]["digest"]
    run([str(reg), "image", "copy", repo + "@" + other, repo + ":v0.0.2"])
    conflict = run(["bash", helper, layout, digest, repo, "v0.0.2"], False)
    assert conflict.returncode
    assert run([str(reg), "image", "digest", repo + ":v0.0.2"]).stdout.strip() == other
    assert run([str(reg), "image", "digest", repo + ":latest"]).stdout.strip() == digest
    invalid = run(["bash", helper, layout, "sha256:" + "0" * 64, repo, "v0.0.3"], False)
    assert invalid.returncode
    assert "v0.0.3" not in run([str(reg), "tag", "ls", repo]).stdout.splitlines()
    result = {
        "tool": "regctl v0.11.7",
        "binary_sha256": "3737fbbdd791e04e7a831640b681f3397a376498e80e2ad9b1b2d27296f239bc",
        "exact_index_digest": digest,
        "verified_objects": len(seen),
        "attestation_types": types,
        "checks": {
            "initial_publish": True,
            "same_digest_replay": True,
            "existing_different_tag_refused": True,
            "missing_blob_refused_without_tag": True,
            "byte_identical_recursive_index_blobs": True,
        },
        "scope": "temporary localhost registry; no production publication",
    }
    print(json.dumps(result))
finally:
    subprocess.run(["docker", "stop", cid], stdout=subprocess.DEVNULL, check=True)
    private.cleanup()
