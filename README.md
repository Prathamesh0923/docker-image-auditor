![Docker Image Auditor](docs/card.png)

# Docker Image Auditor

A small Python CLI that opens a Docker image, walks every layer and tells you:

- **Size hotspots**: size of each layer and the command that created it, the largest directories and files, and package caches left behind (`/var/lib/apt/lists`, `~/.cache/pip`, `~/.npm`, ...).
- **Wasted space**: bytes still stored in a layer even though a later layer deleted or overwrote them (the classic `COPY` in one step, `rm` in the next).
- **Root usage**: whether the container runs as root (`USER` unset, `root` or `0`). It also lists setuid/setgid binaries.
- **Leaked build-time secrets**:
  - secret-looking `ENV` values baked into the image config (`*_TOKEN`, `*PASSWORD*`, `*_KEY`, ...)
  - build `ARG` values that the classic builder records in history (`|1 NPM_TOKEN=... /bin/sh -c ...`)
  - inline secrets in `RUN` lines, and known token formats (AWS, GitHub, GitLab, Slack, Stripe, Google, npm, private key blocks, `user:pass@` URLs, Bearer tokens)
  - secret files (`.env`, `id_rsa`, `.npmrc`, `.aws/credentials`, `.git/config`, `*.pem`, ...), **including ones deleted in a later layer**, which can still be pulled out of the image.

Every secret value is **masked** in the output (`fa************00 (len=20)`), so the report is safe to paste into CI logs.

## Tech stack

- Python 3.9+ (tested on 3.12)
- Standard library only: `tarfile`, `json`, `argparse`, `re`, `unittest`. No runtime dependencies.
- It reads `docker save` archives directly, in both the classic layout and the OCI layout used by Docker 25+ (gzipped blobs). The Docker daemon is only needed if you pass an image name instead of a `.tar` file.

## Setup

```bash
cd docker-image-auditor
python3 -m venv venv
source venv/bin/activate
pip install -e .                    # optional: adds the `docker-image-auditor` command
pip install -r requirements-dev.txt # optional: pytest
```

Without installing, `python3 -m docker_image_auditor ...` works from the project folder.

Configuration is optional. See `.env.example`: `DIA_DOCKER_BIN` picks the docker binary, and `NO_COLOR` turns off colours. Export them in your shell. The tool does not load `.env` files itself.

## How to run

```bash
# 1. Audit a saved image archive (no Docker needed)
docker save -o myapp.tar myapp:latest
python3 -m docker_image_auditor myapp.tar

# 2. Or let the tool call `docker save` for you
python3 -m docker_image_auditor myapp:latest

# 3. Try it with the built-in demo image (no Docker at all)
python3 -m docker_image_auditor.sample demo.tar
python3 -m docker_image_auditor demo.tar
```

### Options

| Flag | Meaning |
|---|---|
| `--json` | Print JSON instead of the text report |
| `-o FILE` | Write the report to a file |
| `--top N` | Number of hotspot rows to show (default 10) |
| `--min-size MB` | Hide hotspot files/dirs smaller than this (default 1) |
| `--waste-threshold MB` | Report caches and wasted space at or above this size (default 5) |
| `--fail-on SEVERITY` | `info`/`low`/`medium`/`high`/`critical`/`never`. Exit with code 1 if any finding is at this level or higher (default `high`) |
| `--no-color` | Plain output |
| `--docker-bin PATH` | docker executable (env `DIA_DOCKER_BIN`) |

Exit codes: `0` = OK, `1` = findings at or above `--fail-on`, `2` = the image could not be loaded.

## Example usage

```text
$ python3 -m docker_image_auditor demo.tar --no-color
Docker Image Audit: demo/bad-image:latest
Total size (uncompressed): 83.0 MB   Layers: 4   User: root (default)

Layers
    #        SIZE      %   FILES  CREATED BY
    0      1.0 MB    1.2       3  ADD file:abc123 in /
    1     42.0 MB   50.6       2  |1 NPM_TOKEN=fa************00 (len=20) RUN apt-get update && apt-get install -y libbig
    2     40.0 MB   48.2       4  COPY dir:def456 in /app
    3         0 B    0.0       0  RUN rm -rf /app/data /root/.ssh/id_rsa

Size hotspots: files
     30.0 MB  /usr/lib/libbig.so
     12.0 MB  /var/lib/apt/lists/deb.debian.org_dists_main

Wasted space: 40.0 MB (stored in a layer, then deleted or overwritten)
     40.0 MB  /app/data/model.bin  (layer 2, deleted in layer 3)
        25 B  /root/.ssh/id_rsa  (layer 2, deleted in layer 3)

Findings (9)
  [CRITICAL] Build-time value for NPM_TOKEN is stored in image history (layer 1)
  [CRITICAL] Secret-looking env var API_KEY is set in the image
  [HIGH] SSH private key deleted later but still stored in layer 2: /root/.ssh/id_rsa (layer 2)
  [HIGH] Container runs as root
  [HIGH] dotenv file in final image: /app/.env (layer 2)
  [MEDIUM] Package/build cache left in image: /var/lib/apt/lists (12.0 MB)
  [MEDIUM] 40.0 MB stored in layers but deleted/overwritten later (layer 2)
  [LOW] 1 setuid/setgid binaries present
  [INFO] Layer 1 holds 50.6% of the image (42.0 MB) (layer 1)

Summary: 2 critical, 3 high, 2 medium, 1 low, 1 info
```

(Shortened. The real output also shows the directory hotspots and a hint for fixing each finding.)

Use it as a CI gate:

```bash
docker build -t myapp:ci .
docker save -o myapp.tar myapp:ci
python3 -m docker_image_auditor myapp.tar --json -o audit.json --fail-on high
```

## Tests

```bash
python3 -m unittest discover -s tests -t . -v   # standard library only
# or, if pytest is installed:
pytest
```

The tests build synthetic `docker save` archives in a temp folder (classic and OCI layouts). They cover whiteouts, wasted-space math, root detection, secret detection and masking, secret files, hotspots, and CLI exit codes.

## Project layout

```
docker_image_auditor/
  image.py      # read docker-save tarballs, apply whiteouts, optional `docker save`
  analyzers.py  # checks: size, waste, caches, root, setuid, env/history/file secrets
  report.py     # text and JSON rendering
  cli.py        # argparse entry point
  sample.py     # synthetic image builder (tests + demo)
tests/test_auditor.py
```

## Limitations

- Secret detection uses patterns and can miss secrets or flag false positives. Treat findings as review prompts.
- File contents are not scanned, only paths, history and config. A secret inside an ordinary file is not detected.
- BuildKit does not record `ARG` values in `RUN` history the way the classic builder does. Values set with `ENV`, or written inline in commands, are still caught.