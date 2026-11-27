"""Load a Docker image from a `docker save` tarball (legacy or OCI layout).

Only the standard library is used. Layers are streamed one at a time, so the
whole image never has to be unpacked to disk.
"""

from __future__ import annotations

import json
import os
import posixpath
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List

WHITEOUT_PREFIX = ".wh."
OPAQUE_WHITEOUT = ".wh..wh..opq"


class ImageLoadError(Exception):
    """Raised when an image archive cannot be read."""


@dataclass
class FileEntry:
    path: str
    size: int
    mode: int
    uid: int
    gid: int
    is_dir: bool = False
    is_symlink: bool = False


@dataclass
class Layer:
    index: int
    digest: str
    created_by: str = ""
    compressed_size: int = 0
    files: List[FileEntry] = field(default_factory=list)
    # Paths removed by this layer (whiteouts), normalised without the .wh. prefix.
    deleted: List[str] = field(default_factory=list)
    # Directories made opaque by this layer (everything below from lower layers is hidden).
    opaque_dirs: List[str] = field(default_factory=list)

    @property
    def size(self) -> int:
        return sum(f.size for f in self.files)


@dataclass
class Image:
    name: str
    config: dict
    layers: List[Layer]
    # History entries that did not create a layer (ENV, ARG, LABEL, USER ...).
    history: List[dict] = field(default_factory=list)

    @property
    def total_size(self) -> int:
        return sum(layer.size for layer in self.layers)

    @property
    def container_config(self) -> dict:
        return self.config.get("config") or {}


def _norm(path: str) -> str:
    return posixpath.normpath("/" + path.lstrip("/"))


def _read_json(tar: tarfile.TarFile, name: str) -> dict:
    try:
        member = tar.getmember(name)
    except KeyError as exc:
        raise ImageLoadError(f"archive is missing {name!r}") from exc
    fh = tar.extractfile(member)
    if fh is None:
        raise ImageLoadError(f"{name!r} is not a regular file")
    try:
        return json.load(fh)
    except json.JSONDecodeError as exc:
        raise ImageLoadError(f"{name!r} is not valid JSON: {exc}") from exc


def _read_layer(outer: tarfile.TarFile, member_name: str, index: int, created_by: str) -> Layer:
    try:
        member = outer.getmember(member_name)
    except KeyError as exc:
        raise ImageLoadError(f"layer {member_name!r} not found in archive") from exc

    # Docker 25+ writes OCI layouts where layer blobs can be symlinks to other blobs.
    while member.issym() or member.islnk():
        target = member.linkname
        if member.issym():
            target = posixpath.normpath(posixpath.join(posixpath.dirname(member.name), target))
        member = outer.getmember(target)

    digest = posixpath.basename(member_name)
    if digest == "layer.tar":
        digest = posixpath.basename(posixpath.dirname(member_name))
    layer = Layer(index=index, digest=digest, created_by=created_by, compressed_size=member.size)

    fh = outer.extractfile(member)
    if fh is None:
        raise ImageLoadError(f"layer {member_name!r} is not a regular file")
    try:
        with tarfile.open(fileobj=fh, mode="r:*") as inner:
            for entry in inner:
                path = _norm(entry.name)
                base = posixpath.basename(path)
                parent = posixpath.dirname(path)
                if base == OPAQUE_WHITEOUT:
                    layer.opaque_dirs.append(parent)
                    continue
                if base.startswith(WHITEOUT_PREFIX):
                    layer.deleted.append(posixpath.join(parent, base[len(WHITEOUT_PREFIX):]))
                    continue
                layer.files.append(
                    FileEntry(
                        path=path,
                        size=entry.size if entry.isfile() else 0,
                        mode=entry.mode,
                        uid=entry.uid,
                        gid=entry.gid,
                        is_dir=entry.isdir(),
                        is_symlink=entry.issym(),
                    )
                )
    except tarfile.TarError as exc:
        raise ImageLoadError(f"layer {member_name!r} is not a valid tar: {exc}") from exc
    return layer


def load_image_tar(path: str) -> Image:
    """Parse a `docker save` archive into an :class:`Image`."""
    if not os.path.isfile(path):
        raise ImageLoadError(f"file not found: {path}")
    try:
        outer = tarfile.open(path, mode="r:*")
    except tarfile.TarError as exc:
        raise ImageLoadError(f"not a tar archive: {path}: {exc}") from exc

    with outer:
        manifest = _read_json(outer, "manifest.json")
        if not isinstance(manifest, list) or not manifest:
            raise ImageLoadError("manifest.json is empty or malformed")
        entry = manifest[0]
        config = _read_json(outer, entry["Config"])
        tags = entry.get("RepoTags") or []
        name = tags[0] if tags else posixpath.basename(path)

        history = config.get("history") or []
        layer_history = [h for h in history if not h.get("empty_layer")]
        empty_history = [h for h in history if h.get("empty_layer")]

        layers: List[Layer] = []
        for i, layer_name in enumerate(entry.get("Layers") or []):
            created_by = layer_history[i].get("created_by", "") if i < len(layer_history) else ""
            layers.append(_read_layer(outer, layer_name, i, created_by))

    return Image(name=name, config=config, layers=layers, history=empty_history)


def save_image(image_ref: str, docker_bin: str = "docker") -> str:
    """Run `docker save` for *image_ref* and return the path of the temp tarball.

    The caller is responsible for deleting the returned file.
    """
    if shutil.which(docker_bin) is None:
        raise ImageLoadError(
            f"'{docker_bin}' not found on PATH. Export the image yourself with "
            f"`docker save -o image.tar {image_ref}` and pass the .tar file instead."
        )
    fd, out_path = tempfile.mkstemp(prefix="dia-", suffix=".tar")
    os.close(fd)
    result = subprocess.run(
        [docker_bin, "save", "-o", out_path, image_ref],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        os.unlink(out_path)
        raise ImageLoadError(f"docker save failed: {result.stderr.strip()}")
    return out_path


def load_image(target: str, docker_bin: str = "docker") -> Image:
    """Load from a tar path if it exists, otherwise treat *target* as an image reference."""
    if os.path.isfile(target):
        return load_image_tar(target)
    tmp = save_image(target, docker_bin=docker_bin)
    try:
        image = load_image_tar(tmp)
        image.name = target
        return image
    finally:
        os.unlink(tmp)


def final_filesystem(image: Image) -> Dict[str, FileEntry]:
    """Return the merged filesystem view (path -> entry) after applying all layers."""
    fs: Dict[str, FileEntry] = {}
    for layer in image.layers:
        _apply_deletions(fs, layer)
        for f in layer.files:
            fs[f.path] = f
    return fs


def _apply_deletions(fs: Dict[str, FileEntry], layer: Layer) -> None:
    for d in layer.opaque_dirs:
        prefix = d.rstrip("/") + "/"
        for p in [p for p in fs if p.startswith(prefix)]:
            del fs[p]
    for d in layer.deleted:
        prefix = d.rstrip("/") + "/"
        for p in [p for p in fs if p == d or p.startswith(prefix)]:
            del fs[p]
