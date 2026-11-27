"""Build synthetic `docker save` archives.

Used by the test-suite and to create a demo image so the tool can be tried
without Docker installed:

    python -m docker_image_auditor.sample demo.tar
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import sys
import tarfile
from typing import Dict, List, Optional, Union

# A layer spec maps path -> file content (bytes), or a dict with extra options:
#   {"data": b"...", "mode": 0o4755, "uid": 0}
# A path ending in "/" is a directory. Whiteouts are written as ".wh.<name>".
LayerSpec = Dict[str, Union[bytes, dict]]


def _layer_bytes(spec: LayerSpec, gzipped: bool = False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path, value in spec.items():
            opts = value if isinstance(value, dict) else {"data": value}
            info = tarfile.TarInfo(path.rstrip("/"))
            info.uid = opts.get("uid", 0)
            info.gid = opts.get("gid", 0)
            if path.endswith("/"):
                info.type = tarfile.DIRTYPE
                info.mode = opts.get("mode", 0o755)
                tar.addfile(info)
            else:
                data = opts.get("data", b"")
                info.size = len(data)
                info.mode = opts.get("mode", 0o644)
                tar.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    return gzip.compress(raw) if gzipped else raw


def _add(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    tar.addfile(info, io.BytesIO(data))


def build_image_tar(
    path: str,
    layers: List[LayerSpec],
    config: Optional[dict] = None,
    history: Optional[List[dict]] = None,
    tag: str = "sample:latest",
    oci: bool = False,
) -> str:
    """Write a docker-save style archive to *path* and return the path.

    ``oci=True`` uses the Docker 25+ layout (blobs/sha256/<digest>, gzipped layers);
    otherwise the classic ``<id>/layer.tar`` layout is used.
    """
    config = dict(config or {})
    blobs = [_layer_bytes(spec, gzipped=oci) for spec in layers]
    digests = [hashlib.sha256(b).hexdigest() for b in blobs]

    if history is None:
        history = [{"created_by": f"/bin/sh -c #(nop) ADD layer {i}"} for i in range(len(layers))]
    image_config = {
        "architecture": "amd64",
        "os": "linux",
        "config": config,
        "history": history,
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{d}" for d in digests]},
    }
    config_bytes = json.dumps(image_config).encode()
    config_digest = hashlib.sha256(config_bytes).hexdigest()

    with tarfile.open(path, mode="w") as tar:
        if oci:
            layer_names = [f"blobs/sha256/{d}" for d in digests]
            config_name = f"blobs/sha256/{config_digest}"
            _add(tar, "oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
        else:
            layer_names = [f"{d}/layer.tar" for d in digests]
            config_name = f"{config_digest}.json"
        for name, blob in zip(layer_names, blobs):
            _add(tar, name, blob)
        _add(tar, config_name, config_bytes)
        manifest = [{"Config": config_name, "RepoTags": [tag], "Layers": layer_names}]
        _add(tar, "manifest.json", json.dumps(manifest).encode())
    return path


MB = 1024 * 1024


def build_demo_image(path: str) -> str:
    """A deliberately bad image that triggers most checks.

    All "secrets" below are obviously fake placeholders for demonstration.
    """
    layers: List[LayerSpec] = [
        {  # base OS
            "bin/": b"",
            "bin/sh": {"data": b"\x7fELF" + b"\0" * (1 * MB), "mode": 0o755},
            "usr/bin/passwd": {"data": b"\x7fELF" + b"\0" * 2048, "mode": 0o4755},
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
        },
        {  # apt-get install without cleanup
            "var/lib/apt/lists/deb.debian.org_dists_main": b"\0" * (12 * MB),
            "usr/lib/libbig.so": b"\0" * (30 * MB),
        },
        {  # COPY . /app  (pulled in a .env and an SSH key)
            "app/": b"",
            "app/main.py": b"print('hello')\n",
            "app/.env": b"DB_PASSWORD=not-a-real-password\n",
            "app/data/model.bin": b"\0" * (40 * MB),
            "root/.ssh/id_rsa": b"-----BEGIN FAKE KEY-----\n",
        },
        {  # RUN rm -rf /app/data  (doesn't shrink the image)
            "app/data/.wh.model.bin": b"",
            "root/.ssh/.wh.id_rsa": b"",
        },
    ]
    history = [
        {"created_by": "/bin/sh -c #(nop) ADD file:abc123 in / "},
        {"created_by": "/bin/sh -c #(nop)  ARG NPM_TOKEN", "empty_layer": True},
        {"created_by": "|1 NPM_TOKEN=fake-demo-token-0000 /bin/sh -c apt-get update && apt-get install -y libbig"},
        {"created_by": "/bin/sh -c #(nop) ENV API_KEY=fake-demo-key-1234", "empty_layer": True},
        {"created_by": "/bin/sh -c #(nop) COPY dir:def456 in /app "},
        {"created_by": "/bin/sh -c rm -rf /app/data /root/.ssh/id_rsa"},
        {"created_by": '/bin/sh -c #(nop)  CMD ["python" "/app/main.py"]', "empty_layer": True},
    ]
    config = {
        "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "API_KEY=fake-demo-key-1234"],
        "Cmd": ["python", "/app/main.py"],
    }
    return build_image_tar(path, layers, config=config, history=history, tag="demo/bad-image:latest")


if __name__ == "__main__":  # pragma: no cover
    out = sys.argv[1] if len(sys.argv) > 1 else "demo-image.tar"
    build_demo_image(out)
    print(f"Wrote demo image archive to {out}")
