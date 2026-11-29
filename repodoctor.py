"""RepoDoctor: a local repository hygiene and risk scanner."""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = "1.0.0"
DEFAULT_IGNORES = {".git", ".venv", "venv", "node_modules", "__pycache__", ".idea", ".gradle", "build", "dist", "vendor"}
TEXT_SUFFIXES = {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt", ".kts", ".go", ".rs", ".rb", ".php", ".sh", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".properties", ".env", ".txt", ".md", ".json", ".xml", ".gradle", ".sql"}
SECRET_PATTERNS = (
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
)

@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    path: str | None = None
    line: int | None = None

def _relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()

def _walk_files(root: Path, ignores: set[str]):
    for path in root.rglob("*"):
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if any(part in ignores for part in rel.parts):
            continue
        if path.is_file():
            yield path

def scan_repository(root: str | Path, max_file_mb: float = 5.0, extra_ignores: tuple[str, ...] = ()) -> list[Finding]:
    root = Path(root).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Not a directory: {root}")

    ignores = DEFAULT_IGNORES | set(extra_ignores)
    files = list(_walk_files(root, ignores))
    rels = {_relative(p, root) for p in files}
    names = {p.name.lower() for p in files}
    findings: list[Finding] = []

    if not any(name in names for name in ("readme.md", "readme.rst", "readme.txt")):
        findings.append(Finding("DOC001", "warning", "No README file found. Add setup, usage, and project-scope documentation."))
    if not any(name in names for name in ("license", "license.md", "license.txt", "copying")):
        findings.append(Finding("LEGAL001", "warning", "No license file found. State how others may use and redistribute this project."))
    if ".gitignore" not in names:
        findings.append(Finding("GIT001", "info", "No .gitignore found. Exclude generated files, local secrets, and build output."))
    if not any(p.startswith(".github/workflows/") for p in rels):
        findings.append(Finding("CI001", "info", "No GitHub Actions workflow found. Consider adding automated checks."))
    if not any(
        p.startswith(("test/", "tests/")) or Path(p).name.lower().startswith(("test_", "tests_")) or Path(p).name.lower().endswith(("_test.py", ".spec.js", ".test.js", ".test.ts"))
        for p in rels
    ):
        findings.append(Finding("TEST001", "warning", "No recognizable test files found."))

    limit = max_file_mb * 1024 * 1024
    for path in files:
        rel = _relative(path, root)
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > limit:
            findings.append(Finding("SIZE001", "warning", f"File is {size / 1024 / 1024:.1f} MiB; review whether generated or binary data belongs in Git.", rel))
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name.lower() not in {".env", "dockerfile"}:
            continue
        if size > min(limit, 2 * 1024 * 1024):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for line_no, line in enumerate(text.splitlines(), 1):
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(Finding("SEC001", "error", f"Possible {label} credential detected. Rotate it if real; remove it from history as well.", rel, line_no))
                    break
    return findings

def _render_text(findings: list[Finding]) -> str:
    if not findings:
        return "RepoDoctor: no configured checks reported issues."
    lines = [f"RepoDoctor: {len(findings)} finding(s)"]
    for item in findings:
        location = ""
        if item.path:
            location = f" [{item.path}{':' + str(item.line) if item.line else ''}]"
        lines.append(f"{item.severity.upper():7} {item.code}{location} — {item.message}")
    return "\n".join(lines)

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit repository hygiene locally; files are never uploaded.")
    parser.add_argument("path", nargs="?", default=".", help="Repository directory (default: current directory)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    parser.add_argument("--max-file-mb", type=float, default=5.0, help="Warn about files larger than this size (default: 5)")
    parser.add_argument("--exclude", action="append", default=[], help="Ignore an additional directory name (repeatable)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)
    if args.max_file_mb <= 0:
        parser.error("--max-file-mb must be greater than zero")
    try:
        findings = scan_repository(args.path, args.max_file_mb, tuple(args.exclude))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"version": VERSION, "findings": [asdict(x) for x in findings]}, indent=2))
    else:
        print(_render_text(findings))
    return 1 if any(item.severity == "error" for item in findings) else 0

if __name__ == "__main__":
    raise SystemExit(main())
