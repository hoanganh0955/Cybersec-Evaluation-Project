#!/usr/bin/env python3
"""Unpack an OCI image layout (skopeo oci: transport) into a plain rootfs dir.

OCI layers express deletions with whiteout entries: a file named `.wh.<name>`
means `<name>` from a lower layer is removed, and `.wh..wh..opq` means the
directory contents are opaque (all lower-layer children are removed). A plain
tar extraction silently keeps the deleted files, which leaves the rootfs with a
mixture of two images -- e.g. the second MPM that the PHP image deliberately
drops. So whiteouts are applied after each layer's own files are unpacked.
"""
import json
import os
import subprocess
import sys
import tarfile

SRC, DST = sys.argv[1], sys.argv[2]
blobs = os.path.join(SRC, "blobs", "sha256")


def blob(digest):
    return os.path.join(blobs, digest.split(":")[1])


def apply_whiteouts(path, dest):
    with tarfile.open(path, "r:*") as t:
        for m in t:
            base = os.path.basename(m.name.rstrip("/"))
            parent = os.path.dirname(m.name.rstrip("/"))
            if base == ".wh..wh..opq":
                d = os.path.join(dest, parent)
                for child in os.listdir(d) if os.path.isdir(d) else []:
                    p = os.path.join(d, child)
                    subprocess.run(["rm", "-rf", p], check=False)
            elif base.startswith(".wh."):
                target = os.path.join(dest, parent, base[len(".wh."):])
                subprocess.run(["rm", "-rf", target], check=False)


index = json.load(open(os.path.join(SRC, "index.json")))
desc = index["manifests"][0]
print("ref:", desc.get("annotations", {}).get("org.opencontainers.image.ref.name"))
print("manifest:", desc["digest"])
manifest = json.load(open(blob(desc["digest"])))
cfg = json.load(open(blob(manifest["config"]["digest"])))
print("created:", cfg.get("created"), "arch:", cfg.get("architecture"))

os.makedirs(DST, exist_ok=True)
for i, layer in enumerate(manifest["layers"], 1):
    path = blob(layer["digest"])
    print(f"[{i}/{len(manifest['layers'])}] {layer['digest'][:19]}")
    subprocess.run(["tar", "-x", "-f", path, "-C", DST, "--numeric-owner",
                    "--exclude=dev/*", "--exclude=*.wh.*"], check=True)
    apply_whiteouts(path, DST)
print("rootfs:", DST)
