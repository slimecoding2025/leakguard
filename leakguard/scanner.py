"""Scan text, directory trees, staged changes and git history."""

import fnmatch
import hashlib
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from .rules import PLACEHOLDER, RULES, entropy

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".next"}
MAX_BYTES = 2_000_000
ALLOW_COMMENT = "leakguard:allow"


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    preview: str
    fingerprint: str
    commit: str = ""

    def to_dict(self):
        return asdict(self)


def mask(secret):
    """Never print a whole secret: reports end up in logs."""
    return secret[:4] + "*" * 8 if len(secret) > 8 else "*" * 8


def fingerprint(rule, path, secret):
    return hashlib.sha256(f"{rule}\0{path}\0{secret}".encode()).hexdigest()[:16]


def scan_line(text, path, number, commit=""):
    if ALLOW_COMMENT in text:
        return []
    found, spans = [], []
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            secret = match.group(rule.group)
            start, end = match.span(rule.group)
            if any(start < e and end > s for s, e in spans):
                continue  # a more specific rule already reported it
            if rule.name != "private-key" and PLACEHOLDER.search(secret):
                continue
            if rule.min_entropy and entropy(secret) < rule.min_entropy:
                continue
            spans.append((start, end))
            found.append(Finding(rule.name, rule.severity, path, number, mask(secret),
                                 fingerprint(rule.name, path, secret), commit))
    return found


def scan_text(text, path):
    return [f for n, line in enumerate(text.splitlines(), 1) for f in scan_line(line, path, n)]


def _ignored(relative, patterns):
    return any(fnmatch.fnmatch(relative, p) for p in patterns)


def load_ignore(root):
    file = Path(root) / ".leakguardignore"
    if not file.is_file():
        return []
    lines = (line.strip() for line in file.read_text(encoding="utf-8").splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def scan_path(root):
    root = Path(root)
    patterns = load_ignore(root if root.is_dir() else root.parent)
    files = [root] if root.is_file() else sorted(root.rglob("*"))
    findings = []
    for file in files:
        relative = file.name if root.is_file() else file.relative_to(root).as_posix()
        if file.is_symlink() or not file.is_file():
            continue
        if SKIP_DIRS.intersection(Path(relative).parts) or _ignored(relative, patterns):
            continue
        if file.stat().st_size > MAX_BYTES:
            continue
        data = file.read_bytes()
        if b"\0" not in data[:4096]:
            findings.extend(scan_text(data.decode("utf-8", "replace"), relative))
    return findings


def _git(root, *args):
    result = subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotepath=off", *args],
        capture_output=True, check=True,
    )
    return result.stdout.decode("utf-8", "replace")


def scan_diff(diff, patterns=()):
    """Scan only the added lines of a unified diff."""
    findings, path, commit, number, in_hunk = [], "", "", 0, False
    for line in diff.split("\n"):
        if line.startswith("commit:"):
            commit, in_hunk = line[7:19], False
        elif line.startswith("diff --git "):
            in_hunk = False
        elif not in_hunk and line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("@@"):
            number, in_hunk = int(line.split("+")[1].split()[0].split(",")[0]), True
        elif in_hunk and line.startswith("+"):
            if path and not _ignored(path, patterns):
                findings.extend(scan_line(line[1:], path, number, commit))
            number += 1
    return findings


def scan_staged(root):
    return scan_diff(_git(root, "diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff"),
                     load_ignore(root))


def scan_history(root):
    log = _git(root, "log", "--all", "--reverse", "-p", "--unified=0", "--no-color",
               "--no-ext-diff", "--format=commit:%H")
    unique = {}
    for finding in scan_diff(log, load_ignore(root)):
        unique.setdefault(finding.fingerprint, finding)  # keep the commit that introduced it
    return list(unique.values())
