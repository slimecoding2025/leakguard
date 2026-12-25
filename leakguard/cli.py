"""Command line interface."""

import argparse
import json
import stat
import subprocess
import sys
from pathlib import Path

from . import __version__, scanner

ORDER = {"medium": 1, "high": 2, "critical": 3}
HOOK = "#!/bin/sh\nexec leakguard staged\n"


def load_baseline(path):
    if not path or not Path(path).is_file():
        return set()
    return set(json.loads(Path(path).read_text(encoding="utf-8")))


def install_hook(root):
    out = subprocess.run(["git", "-C", root, "rev-parse", "--git-path", "hooks"],
                         capture_output=True, text=True, check=True).stdout.strip()
    hook = Path(root) / out / "pre-commit"
    if hook.exists():
        print(f"leakguard: {hook} already exists, not overwriting it", file=sys.stderr)
        return 2
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(HOOK)
    hook.chmod(hook.stat().st_mode | stat.S_IEXEC)
    print(f"Installed {hook}")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="leakguard", description="Find leaked secrets before attackers do.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("command", choices=["scan", "staged", "history", "install-hook"])
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--json", action="store_true", help="machine readable output")
    parser.add_argument("--baseline", help="JSON file of accepted fingerprints")
    parser.add_argument("--write-baseline", metavar="FILE", help="accept all current findings")
    parser.add_argument("--fail-on", choices=list(ORDER), default="medium")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "install-hook":
            return install_hook(args.path)
        if not Path(args.path).exists():
            print(f"leakguard: no such path: {args.path}", file=sys.stderr)
            return 2
        run = {"scan": scanner.scan_path, "staged": scanner.scan_staged, "history": scanner.scan_history}
        findings = run[args.command](args.path)
    except (subprocess.CalledProcessError, OSError) as error:
        print(f"leakguard: {error}", file=sys.stderr)
        return 2

    if args.write_baseline:
        Path(args.write_baseline).write_text(json.dumps(sorted({f.fingerprint for f in findings}), indent=2))
        print(f"Wrote {len(findings)} findings to {args.write_baseline}")
        return 0

    accepted = load_baseline(args.baseline)
    findings = [f for f in findings if f.fingerprint not in accepted]
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            where = f"{f.path}:{f.line}" + (f" @ {f.commit}" if f.commit else "")
            print(f"{f.severity.upper():8} {f.rule:20} {where}  {f.preview}")
        print(f"{len(findings)} finding(s)")
    return 1 if any(ORDER[f.severity] >= ORDER[args.fail_on] for f in findings) else 0
