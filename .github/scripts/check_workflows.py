#!/usr/bin/env python3
"""Static check preventing untrusted GitHub Actions expression interpolation in run: blocks."""

from __future__ import annotations

import re
import sys
from pathlib import Path

RUN_KEY_RE = re.compile(r"^(\s*)(?:-\s+)?run:\s*(.*)$")
BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*(?:\s+#.*)?$")
EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}")
UNTRUSTED_CTX_RE = re.compile(r"\b(?:github|inputs)\.[A-Za-z0-9_.-]+")


def check_workflow_file(path: Path) -> list[str]:
    violations: list[str] = []
    lines = path.read_text(encoding="utf-8").splitlines()

    in_run_block = False
    run_base_indent = 0

    for lineno, line in enumerate(lines, start=1):
        if in_run_block:
            if line.strip() == "":
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent <= run_base_indent:
                in_run_block = False
            else:
                violations.extend(_find_violations(path, lineno, line))
                continue

        stripped = line.lstrip(" ")
        if stripped.startswith("#"):
            continue

        match = RUN_KEY_RE.match(line)
        if not match:
            continue

        run_base_indent = len(match.group(1))
        rest = match.group(2).strip()
        if BLOCK_SCALAR_RE.match(rest):
            in_run_block = True
        elif rest:
            violations.extend(_find_violations(path, lineno, rest))

    return violations


def _find_violations(path: Path, lineno: int, text: str) -> list[str]:
    found: list[str] = []
    for expr_match in EXPR_RE.finditer(text):
        expr = expr_match.group(1)
        for ctx_match in UNTRUSTED_CTX_RE.finditer(expr):
            found.append(
                f"{path}:{lineno}: untrusted expression interpolation "
                f"'${{{{ {ctx_match.group(0)} }}}}' inside run: block; pass via env: instead"
            )
    return found


def collect_workflow_files(args: list[str]) -> list[Path]:
    if not args:
        workflows_dir = Path(".github/workflows")
        return sorted(
            p
            for p in workflows_dir.iterdir()
            if p.is_file() and p.suffix in {".yml", ".yaml"}
        )

    files: list[Path] = []
    for raw in args:
        p = Path(raw)
        if p.is_dir():
            files.extend(
                sorted(
                    child
                    for child in p.iterdir()
                    if child.is_file() and child.suffix in {".yml", ".yaml"}
                )
            )
        else:
            files.append(p)
    return files


def main(argv: list[str]) -> int:
    files = collect_workflow_files(argv)
    if not files:
        print("No workflow files found to validate.", file=sys.stderr)
        return 1

    all_violations: list[str] = []
    for workflow in files:
        all_violations.extend(check_workflow_file(workflow))

    if all_violations:
        for violation in all_violations:
            print(f"ERROR: {violation}", file=sys.stderr)
        return 1

    print(f"Validated {len(files)} workflow file(s): no untrusted expressions in run: blocks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
