"""Render an :class:`AuditResult` as terminal text or JSON."""

from __future__ import annotations

import json
import os
import sys
from typing import List

from .analyzers import AuditResult, human_size, severity_rank

COLORS = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[2m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def use_color(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def render_json(result: AuditResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def render_text(result: AuditResult, color: bool = False) -> str:
    def c(key: str, text: str) -> str:
        return f"{COLORS[key]}{text}{COLORS['reset']}" if color else text

    out: List[str] = []
    out.append(c("bold", f"Docker Image Audit: {result.image}"))
    out.append(f"Total size (uncompressed): {human_size(result.total_size)}   "
               f"Layers: {len(result.layers)}   User: {result.user}")
    out.append("")

    out.append(c("bold", "Layers"))
    out.append(f"  {'#':>3}  {'SIZE':>10}  {'%':>5}  {'FILES':>6}  CREATED BY")
    for layer in result.layers:
        out.append(f"  {layer['index']:>3}  {human_size(layer['size']):>10}  {layer['percent']:>5}  "
                   f"{layer['files']:>6}  {layer['created_by'] or '-'}")
    out.append("")

    if result.largest_dirs:
        out.append(c("bold", "Size hotspots: directories"))
        for d in result.largest_dirs:
            out.append(f"  {human_size(d['size']):>10}  {d['path']}")
        out.append("")

    if result.largest_files:
        out.append(c("bold", "Size hotspots: files"))
        for f in result.largest_files:
            out.append(f"  {human_size(f['size']):>10}  {f['path']}")
        out.append("")

    if result.wasted:
        out.append(c("bold", f"Wasted space: {human_size(result.wasted_bytes)} "
                              f"(stored in a layer, then deleted or overwritten)"))
        for w in result.wasted:
            out.append(f"  {human_size(w['size']):>10}  {w['path']}  "
                       f"(layer {w['layer']}, {w['reason']} in layer {w['by_layer']})")
        out.append("")

    out.append(c("bold", f"Findings ({len(result.findings)})"))
    if not result.findings:
        out.append("  No issues found.")
    for f in result.findings:
        tag = c(f.severity, f"[{f.severity.upper()}]")
        where = f" (layer {f.layer})" if f.layer is not None else ""
        out.append(f"  {tag} {f.title}{where}")
        if f.detail:
            out.append(f"      {f.detail}")

    counts = {}
    for f in result.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    if counts:
        summary = ", ".join(f"{n} {s}" for s, n in sorted(counts.items(), key=lambda kv: -severity_rank(kv[0])))
        out.append("")
        out.append(f"Summary: {summary}")
    return "\n".join(out)
