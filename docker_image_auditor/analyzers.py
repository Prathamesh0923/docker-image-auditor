"""Audit checks that run over a loaded :class:`Image`."""

from __future__ import annotations

import posixpath
import re
import stat
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from .image import FileEntry, Image, final_filesystem

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str = ""
    layer: Optional[int] = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AuditOptions:
    top: int = 10
    # Files / dirs smaller than this are not reported as hotspots.
    min_hotspot_bytes: int = 1 * 1024 * 1024
    # Cache dirs / wasted bytes above this become findings.
    waste_threshold_bytes: int = 5 * 1024 * 1024


@dataclass
class AuditResult:
    image: str
    total_size: int
    user: str
    layers: List[dict]
    largest_files: List[dict]
    largest_dirs: List[dict]
    wasted: List[dict]
    wasted_bytes: int
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d

    def max_severity(self) -> Optional[str]:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=severity_rank)


# --------------------------------------------------------------------------- #
# Secret detection helpers
# --------------------------------------------------------------------------- #

SECRET_NAME_RE = re.compile(
    r"(PASSWORD|PASSWD|PWD_?$|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|"
    r"CREDENTIAL|AUTH|_KEY$|^KEY$|DSN|CONN(ECTION)?_?STR)",
    re.IGNORECASE,
)
# Names that look secret-ish but are well-known harmless settings.
SAFE_NAMES = {
    "PWD", "GPG_KEY", "GPG_KEYS", "NODE_AUTH_TOKEN_PLACEHOLDER", "PYTHON_GPG_KEY",
    "NGINX_GPG_KEY", "NGINX_GPGKEY", "NGINX_GPGKEYS", "PHP_GPG_KEYS", "KEYRING",
}
PLACEHOLDER_VALUES = {"", "changeme", "change-me", "xxx", "placeholder", "none", "null", "<redacted>", "dummy"}

# Well-known token formats that are dangerous wherever they show up.
TOKEN_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("AWS access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Basic-auth URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s/@]+@[^\s]+", re.IGNORECASE)),
    ("Bearer token", re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}")),
]

# KEY=value pairs, optionally quoted.
KV_RE = re.compile(r"""(?<![\w-])([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|[^\s;&|]*)""")
# Build-arg prefix that the classic builder puts on RUN lines: "|2 FOO=bar TOKEN=x /bin/sh -c ..."
BUILD_ARG_PREFIX_RE = re.compile(r"^\|(\d+)\s+(.*)$", re.DOTALL)


def mask(value: str) -> str:
    """Hide a secret value but keep enough to recognise it."""
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}{'*' * min(len(value) - 4, 12)}{value[-2:]} (len={len(value)})"


def is_secret_name(name: str) -> bool:
    if name.upper() in SAFE_NAMES:
        return False
    return bool(SECRET_NAME_RE.search(name))


def _strip_quotes(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def _is_real_value(v: str) -> bool:
    v = _strip_quotes(v).strip()
    if v.lower() in PLACEHOLDER_VALUES:
        return False
    # Pure variable references like $TOKEN or ${TOKEN} are not leaks.
    if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", v):
        return False
    return True


def scan_text_for_tokens(text: str) -> List[Tuple[str, str]]:
    """Return (kind, masked_match) for every known token pattern in *text*."""
    hits = []
    for kind, pattern in TOKEN_PATTERNS:
        for m in pattern.finditer(text):
            hits.append((kind, mask(m.group(0))))
    return hits


def redact(text: str) -> str:
    """Mask secret-looking KEY=value pairs and known token formats in *text*."""
    def kv(m: "re.Match") -> str:
        name, value = m.group(1), m.group(2)
        if is_secret_name(name) and _is_real_value(value):
            return f"{name}={mask(_strip_quotes(value))}"
        return m.group(0)

    text = KV_RE.sub(kv, text)
    # Legacy "ENV NAME value" form.
    text = re.sub(
        r"\b(ENV\s+)([A-Za-z_][A-Za-z0-9_]*)\s+(\S.*)$",
        lambda m: m.group(0) if not is_secret_name(m.group(2)) or "=" in m.group(2)
        else f"{m.group(1)}{m.group(2)} {mask(m.group(3))}",
        text,
    )
    for _, pattern in TOKEN_PATTERNS:
        text = pattern.sub(lambda m: mask(m.group(0)), text)
    return text


def parse_build_args(created_by: str) -> Dict[str, str]:
    """Extract build args baked into a RUN history line (`|N K=V ... cmd`)."""
    m = BUILD_ARG_PREFIX_RE.match(created_by.strip())
    if not m:
        return {}
    count = int(m.group(1))
    args: Dict[str, str] = {}
    for kv in KV_RE.finditer(m.group(2)):
        if len(args) >= count:
            break
        args[kv.group(1)] = _strip_quotes(kv.group(2))
    return args


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #

def check_root_user(image: Image) -> List[Finding]:
    cfg = image.container_config
    user = (cfg.get("User") or "").strip()
    name = user.split(":", 1)[0]
    if name in ("", "root", "0"):
        shown = user or "<unset, defaults to root>"
        return [Finding(
            check="root-user",
            severity="high",
            title="Container runs as root",
            detail=f"USER is {shown}. Add a non-root USER in the Dockerfile "
                   f"(e.g. `RUN useradd -r app && USER app`).",
        )]
    return []


def check_setuid_files(fs: Dict[str, FileEntry], limit: int = 20) -> List[Finding]:
    hits = sorted(
        p for p, f in fs.items()
        if not f.is_dir and not f.is_symlink and f.mode & (stat.S_ISUID | stat.S_ISGID)
    )
    if not hits:
        return []
    shown = ", ".join(hits[:limit]) + (f" (+{len(hits) - limit} more)" if len(hits) > limit else "")
    return [Finding(
        check="setuid-files",
        severity="low",
        title=f"{len(hits)} setuid/setgid binaries present",
        detail=f"Review whether these are needed: {shown}",
    )]


def check_env_leaks(image: Image) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()

    # 1. Secrets in the final runtime environment.
    for item in image.container_config.get("Env") or []:
        name, _, value = item.partition("=")
        if is_secret_name(name) and _is_real_value(value):
            findings.append(Finding(
                check="env-secret",
                severity="critical",
                title=f"Secret-looking env var {name} is set in the image",
                detail=f"{name}={mask(value)} — anyone who pulls the image can read it with `docker inspect`.",
            ))
            seen.add((name, value))
        for kind, masked in scan_text_for_tokens(value):
            findings.append(Finding(
                check="env-token",
                severity="critical",
                title=f"{kind} found in env var {name}",
                detail=masked,
            ))

    # 2. Build history: ARG/ENV instructions and RUN lines with build args.
    all_history = [(layer.index, layer.created_by) for layer in image.layers]
    all_history += [(None, h.get("created_by", "")) for h in image.history]
    for layer_idx, created_by in all_history:
        if not created_by:
            continue
        for name, value in _history_assignments(created_by):
            if (name, value) in seen or not is_secret_name(name) or not _is_real_value(value):
                continue
            seen.add((name, value))
            findings.append(Finding(
                check="build-arg-leak",
                severity="critical",
                title=f"Build-time value for {name} is stored in image history",
                detail=f"{name}={mask(_strip_quotes(value))} is visible via `docker history --no-trunc`. "
                       f"Use BuildKit secrets (`RUN --mount=type=secret`) instead of ARG/ENV.",
                layer=layer_idx,
            ))
        for kind, masked in scan_text_for_tokens(created_by):
            key = (kind, masked)
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                check="history-token",
                severity="critical",
                title=f"{kind} found in build history",
                detail=f"{masked} — visible via `docker history --no-trunc`.",
                layer=layer_idx,
            ))
    return findings


def _history_assignments(created_by: str) -> Iterable[Tuple[str, str]]:
    text = created_by.strip()
    yield from parse_build_args(text).items()
    # ENV / ARG instructions (classic builder "#(nop)" form and BuildKit form).
    m = re.search(r"(?:#\(nop\)\s*)?\b(ENV|ARG)\s+(.*)$", text, re.DOTALL)
    if m and (text.startswith(m.group(1)) or "#(nop)" in text):
        body = m.group(2).strip()
        pairs = list(KV_RE.finditer(body))
        if pairs:
            for kv in pairs:
                yield kv.group(1), kv.group(2)
        elif m.group(1) == "ENV":
            # Legacy "ENV KEY value" syntax.
            parts = body.split(None, 1)
            if len(parts) == 2:
                yield parts[0], parts[1]
    # Inline assignments inside RUN commands, e.g. `export TOKEN=abc && ...`.
    if "#(nop)" not in text:
        for kv in KV_RE.finditer(text):
            yield kv.group(1), kv.group(2)


SECRET_FILE_PATTERNS = [
    (re.compile(r"/id_(rsa|dsa|ecdsa|ed25519)$"), "SSH private key"),
    (re.compile(r"/\.ssh/authorized_keys$"), "SSH authorized_keys"),
    (re.compile(r"/\.env(\.[\w.-]+)?$"), "dotenv file"),
    (re.compile(r"/\.npmrc$"), "npm credentials (.npmrc)"),
    (re.compile(r"/\.pypirc$"), "PyPI credentials (.pypirc)"),
    (re.compile(r"/\.netrc$"), ".netrc credentials"),
    (re.compile(r"/\.git-credentials$"), "git credentials"),
    (re.compile(r"/\.aws/credentials$"), "AWS credentials"),
    (re.compile(r"/\.docker/config\.json$"), "Docker registry auth"),
    (re.compile(r"/\.kube/config$"), "kubeconfig"),
    (re.compile(r"\.(pem|key|p12|pfx|jks)$"), "private key / keystore"),
    (re.compile(r"/\.git/config$"), "git repository metadata (.git)"),
]
# Public CA bundles and package-shipped keys are fine.
SECRET_FILE_ALLOW = re.compile(
    r"^/(etc/ssl/certs|usr/share/ca-certificates|etc/ca-certificates|usr/share/keyrings|"
    r"etc/apt/trusted\.gpg\.d|usr/lib/python3[^/]*/(site|dist)-packages/certifi)/"
    r"|/site-packages/.*/tests?/|/node_modules/.*/test/"
)
DOTENV_EXAMPLE = re.compile(r"/\.env\.(example|sample|template|dist)$")


def _classify_secret_file(path: str) -> Optional[str]:
    if SECRET_FILE_ALLOW.search(path) or DOTENV_EXAMPLE.search(path):
        return None
    for pattern, label in SECRET_FILE_PATTERNS:
        if pattern.search(path):
            return label
    return None


def check_secret_files(image: Image, fs: Dict[str, FileEntry]) -> List[Finding]:
    findings: List[Finding] = []
    for layer in image.layers:
        for f in layer.files:
            if f.is_dir or f.is_symlink:
                continue
            label = _classify_secret_file(f.path)
            if not label:
                continue
            if fs.get(f.path) is f:
                findings.append(Finding(
                    check="secret-file",
                    severity="high",
                    title=f"{label} in final image: {f.path}",
                    detail="Remove it from the build context (.dockerignore) or use a multi-stage build.",
                    layer=layer.index,
                ))
            else:
                findings.append(Finding(
                    check="deleted-secret-file",
                    severity="high",
                    title=f"{label} deleted later but still stored in layer {layer.index}: {f.path}",
                    detail="Deleting a file in a later layer does not remove it from earlier layers; "
                           "it can be extracted with `docker save`. Never COPY secrets into a layer.",
                    layer=layer.index,
                ))
    return findings


CACHE_DIRS = [
    "/var/lib/apt/lists",
    "/var/cache/apt",
    "/var/cache/apk",
    "/var/cache/yum",
    "/var/cache/dnf",
    "/root/.cache",
    "/root/.npm",
    "/root/.cargo/registry",
    "/root/.m2/repository",
    "/root/.gradle/caches",
    "/usr/local/share/.cache",
    "/home/*/.cache",
    "/tmp",
]


def _cache_root(path: str) -> Optional[str]:
    for d in CACHE_DIRS:
        if "*" in d:
            pat = re.escape(d).replace(r"\*", r"[^/]+")
            m = re.match(pat + "/", path)
            if m:
                return m.group(0).rstrip("/")
        elif path.startswith(d + "/"):
            return d
    return None


def check_cache_dirs(fs: Dict[str, FileEntry], opts: AuditOptions) -> List[Finding]:
    totals: Dict[str, int] = defaultdict(int)
    for path, f in fs.items():
        root = _cache_root(path)
        if root:
            totals[root] += f.size
    findings = []
    for root, size in sorted(totals.items(), key=lambda kv: -kv[1]):
        if size >= opts.waste_threshold_bytes:
            findings.append(Finding(
                check="cache-dir",
                severity="medium",
                title=f"Package/build cache left in image: {root} ({human_size(size)})",
                detail="Clean it in the same RUN step that creates it "
                       "(e.g. `rm -rf /var/lib/apt/lists/*`, `pip install --no-cache-dir`).",
            ))
    return findings


# --------------------------------------------------------------------------- #
# Size analysis
# --------------------------------------------------------------------------- #

def compute_wasted(image: Image) -> List[dict]:
    """Files stored in a layer but overwritten or deleted by a later layer."""
    live: Dict[str, Tuple[int, int]] = {}  # path -> (layer index, size)
    wasted: List[dict] = []

    def waste(path: str, reason: str, by_layer: int) -> None:
        idx, size = live.pop(path)
        if size:
            wasted.append({"path": path, "size": size, "layer": idx, "reason": reason, "by_layer": by_layer})

    for layer in image.layers:
        for d in layer.opaque_dirs:
            prefix = d.rstrip("/") + "/"
            for p in [p for p in live if p.startswith(prefix)]:
                waste(p, "deleted", layer.index)
        for d in layer.deleted:
            prefix = d.rstrip("/") + "/"
            for p in [p for p in live if p == d or p.startswith(prefix)]:
                waste(p, "deleted", layer.index)
        for f in layer.files:
            if f.is_dir:
                continue
            if f.path in live:
                waste(f.path, "overwritten", layer.index)
            live[f.path] = (layer.index, f.size)
    wasted.sort(key=lambda w: -w["size"])
    return wasted


def largest_dirs(fs: Dict[str, FileEntry], depth: int = 3) -> List[Tuple[str, int]]:
    totals: Dict[str, int] = defaultdict(int)
    for path, f in fs.items():
        if f.is_dir or not f.size:
            continue
        parts = path.strip("/").split("/")[:-1]
        for d in range(1, min(depth, len(parts)) + 1):
            totals["/" + "/".join(parts[:d])] += f.size
    return sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def _shorten(cmd: str, width: int = 90) -> str:
    cmd = redact(" ".join(cmd.split()))
    cmd = cmd.replace("/bin/sh -c #(nop) ", "").replace("/bin/sh -c ", "RUN ")
    return cmd if len(cmd) <= width else cmd[: width - 3] + "..."


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def audit(image: Image, opts: Optional[AuditOptions] = None) -> AuditResult:
    opts = opts or AuditOptions()
    fs = final_filesystem(image)
    total = image.total_size

    layers = [{
        "index": layer.index,
        "digest": layer.digest[:19],
        "size": layer.size,
        "percent": round(100.0 * layer.size / total, 1) if total else 0.0,
        "files": sum(1 for f in layer.files if not f.is_dir),
        "created_by": _shorten(layer.created_by),
    } for layer in image.layers]

    files = sorted((f for f in fs.values() if not f.is_dir), key=lambda f: (-f.size, f.path))
    largest_files = [{"path": f.path, "size": f.size} for f in files[: opts.top] if f.size >= opts.min_hotspot_bytes]

    dirs = [{"path": p, "size": s} for p, s in largest_dirs(fs) if s >= opts.min_hotspot_bytes][: opts.top]

    wasted = compute_wasted(image)
    wasted_bytes = sum(w["size"] for w in wasted)

    findings: List[Finding] = []
    findings += check_root_user(image)
    findings += check_env_leaks(image)
    findings += check_secret_files(image, fs)
    findings += check_cache_dirs(fs, opts)
    findings += check_setuid_files(fs)
    if wasted_bytes >= opts.waste_threshold_bytes:
        top = wasted[0]
        findings.append(Finding(
            check="wasted-space",
            severity="medium",
            title=f"{human_size(wasted_bytes)} stored in layers but deleted/overwritten later",
            detail=f"Largest: {top['path']} ({human_size(top['size'])}) added in layer {top['layer']}, "
                   f"{top['reason']} in layer {top['by_layer']}. Combine the add and cleanup into one RUN, "
                   f"or use a multi-stage build.",
            layer=top["layer"],
        ))
    for layer in layers:
        if total and layer["size"] >= opts.waste_threshold_bytes and layer["percent"] >= 50 and len(layers) > 1:
            findings.append(Finding(
                check="large-layer",
                severity="info",
                title=f"Layer {layer['index']} holds {layer['percent']}% of the image ({human_size(layer['size'])})",
                detail=layer["created_by"],
                layer=layer["index"],
            ))

    findings.sort(key=lambda f: (-severity_rank(f.severity), f.check, f.title))

    return AuditResult(
        image=image.name,
        total_size=total,
        user=(image.container_config.get("User") or "") or "root (default)",
        layers=layers,
        largest_files=largest_files,
        largest_dirs=dirs,
        wasted=wasted[: opts.top],
        wasted_bytes=wasted_bytes,
        findings=findings,
    )
