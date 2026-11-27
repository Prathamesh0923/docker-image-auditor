"""Command-line interface: `docker-image-auditor <image.tar | image:tag>`."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .analyzers import SEVERITIES, AuditOptions, audit, severity_rank
from .image import ImageLoadError, load_image
from .report import render_json, render_text, use_color

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _mb(value: str) -> int:
    try:
        n = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a number: {value}") from exc
    if n < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return int(n * 1024 * 1024)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="docker-image-auditor",
        description="Inspect a Docker image's layers and report size hotspots, "
                    "root usage and leaked build-time secrets.",
    )
    p.add_argument("target", help="Path to a `docker save` tarball, or an image reference "
                                   "(requires the docker CLI, which will run `docker save`).")
    p.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p.add_argument("-o", "--output", help="Write the report to this file instead of stdout.")
    p.add_argument("--top", type=int, default=10, help="How many hotspot entries to show (default 10).")
    p.add_argument("--min-size", type=_mb, default=_mb("1"), metavar="MB",
                   help="Hide hotspot files/dirs smaller than this many MB (default 1).")
    p.add_argument("--waste-threshold", type=_mb, default=_mb("5"), metavar="MB",
                   help="Report caches / wasted space at or above this many MB (default 5).")
    p.add_argument("--fail-on", choices=SEVERITIES + ["never"], default="high",
                   help="Exit with code 1 if any finding is at or above this severity (default high).")
    p.add_argument("--no-color", action="store_true", help="Disable coloured output.")
    p.add_argument("--docker-bin", default=os.environ.get("DIA_DOCKER_BIN", "docker"),
                   help="docker executable to use for image references (env: DIA_DOCKER_BIN).")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        image = load_image(args.target, docker_bin=args.docker_bin)
    except ImageLoadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    opts = AuditOptions(top=max(args.top, 0), min_hotspot_bytes=args.min_size,
                        waste_threshold_bytes=args.waste_threshold)
    result = audit(image, opts)

    if args.json:
        text = render_json(result)
    else:
        color = not args.no_color and not args.output and use_color()
        text = render_text(result, color=color)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(text)

    worst = result.max_severity()
    if args.fail_on != "never" and worst and severity_rank(worst) >= severity_rank(args.fail_on):
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
