#!/usr/bin/env python3
"""
cli.py — Secure-Commit Command Line Interface
===============================================
Entry point for the Secure-Commit scanner.

Usage:
    secure-commit scan [paths...] [--format ansi|json|sarif] [--verbose]
    secure-commit history [path] [--depth N] [--format ansi|json|sarif]
    secure-commit install [path]
    secure-commit uninstall [path]
    secure-commit hook
"""

import argparse
import sys
from pathlib import Path

from secure_commit import __version__
from secure_commit import installer as install
from secure_commit.engine import reporter
from secure_commit.engine.directory_scanner import scan_paths
from secure_commit.engine.policy_engine import load_policies
from secure_commit.hook import run_pre_commit

try:
    import git
    from secure_commit.engine.secret_scanner import scan_commit_history
except ImportError:
    git = None


def _output_findings(findings: list[dict], fmt: str, context: str = "scan") -> int:
    """Format and print findings, returning 1 if blocking violations exist."""
    if fmt == "json":
        print(reporter.format_json(findings))
    elif fmt == "sarif":
        print(reporter.format_sarif(findings))
    else:
        for finding in findings:
            reporter.print_finding(finding)

        blocking = [
            f for f in findings if f.get("severity", "").upper() in ("CRITICAL", "HIGH")
        ]
        warnings = [
            f for f in findings if f.get("severity", "").upper() in ("MEDIUM", "LOW")
        ]
        reporter.print_summary(blocking, warnings, context=context)
        return 1 if blocking else 0

    return (
        1
        if any(f.get("severity", "").upper() in ("CRITICAL", "HIGH") for f in findings)
        else 0
    )


def run_scan(args) -> int:
    """Run scan across one or more files or directories."""
    try:
        policies = load_policies()
    except Exception as exc:
        print(f"Failed to load policy.yaml: {exc}")
        return 1

    raw_paths = args.paths if getattr(args, "paths", None) else ["."]
    resolved_paths = []
    for raw in raw_paths:
        target = Path(raw).resolve()
        if not target.exists():
            print(f"Error: Path '{target}' does not exist.")
            return 1
        resolved_paths.append(target)

    scanned_files: list[str] = []
    findings = scan_paths(resolved_paths, policies, scanned_files=scanned_files)

    if args.format == "ansi":
        reporter.print_banner()
        if not scanned_files:
            print(
                "  No scannable files found "
                "(empty directory or only ignored/binary files).\n"
            )
            return 0
        reporter.print_scanning_info(
            scanned_files,
            context="scan",
            verbose=getattr(args, "verbose", False),
        )

    return _output_findings(findings, args.format, context="scan")


def run_history(args) -> int:
    """Run Git history scan in the target repository."""
    if not git:
        print(
            "GitPython is not available. Reinstall secure-commit or ensure git is installed."
        )
        return 1

    try:
        policies = load_policies()
    except Exception as exc:
        print(f"Failed to load policy.yaml: {exc}")
        return 1

    target_path = Path(args.path).resolve()
    if not target_path.exists():
        print(f"Error: Path '{target_path}' does not exist.")
        return 1

    try:
        repo = git.Repo(target_path, search_parent_directories=True)
    except Exception as exc:
        print(f"Could not open Git repository at '{target_path}': {exc}")
        return 1

    secret_patterns = policies.get("secret_patterns", [])

    if args.format == "ansi":
        reporter.print_banner()
        reporter.print_history_scan_header(args.depth)

    findings = scan_commit_history(repo, secret_patterns, depth=args.depth)
    return _output_findings(findings, args.format, context="history")


def main():
    parser = argparse.ArgumentParser(
        description="Secure-Commit Governance Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  secure-commit scan .                             Scan current folder\n"
            "  secure-commit scan . --verbose                   List every scanned file in large repos\n"
            "  secure-commit scan pod.yml cron.yml              Scan multiple specific files\n"
            "  secure-commit scan . --format json               Scan and output JSON\n"
            "  secure-commit scan . --format sarif              Scan and output SARIF\n"
            "  secure-commit history --depth 20                 Scan last 20 commits for ghost secrets\n"
            "  secure-commit install                            Enable automatic pre-commit blocking in this repo\n"
            "  secure-commit uninstall                          Remove pre-commit hook from this repo\n"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"secure-commit {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan
    parser_scan = subparsers.add_parser(
        "scan", help="Scan files or directories for secrets and IaC violations"
    )
    parser_scan.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="File(s) or directory path(s) to scan (default: current directory)",
    )
    parser_scan.add_argument(
        "--format", choices=["ansi", "json", "sarif"], default="ansi", help="Output format"
    )
    parser_scan.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="List all scanned files even when scanning large directories",
    )

    # history
    parser_hist = subparsers.add_parser(
        "history", help="Scan Git history for ghost secrets"
    )
    parser_hist.add_argument(
        "path", nargs="?", default=".", help="Repository path (default: current directory)"
    )
    parser_hist.add_argument(
        "--depth", type=int, default=50, help="Number of commits to scan"
    )
    parser_hist.add_argument(
        "--format", choices=["ansi", "json", "sarif"], default="ansi", help="Output format"
    )

    # hook
    subparsers.add_parser(
        "hook", help="Run pre-commit check on staged Git files and recent history"
    )

    # install
    parser_inst = subparsers.add_parser(
        "install", help="Install the pre-commit hook into a Git repository"
    )
    parser_inst.add_argument(
        "path", nargs="?", default=".", help="Repository path (default: current directory)"
    )

    # uninstall
    parser_uninst = subparsers.add_parser(
        "uninstall", help="Uninstall the pre-commit hook from a Git repository"
    )
    parser_uninst.add_argument(
        "path", nargs="?", default=".", help="Repository path (default: current directory)"
    )

    args = parser.parse_args()

    if args.command == "scan":
        sys.exit(run_scan(args))
    elif args.command == "history":
        sys.exit(run_history(args))
    elif args.command == "hook":
        sys.exit(run_pre_commit())
    elif args.command == "install":
        sys.exit(install.run_install(args.path))
    elif args.command == "uninstall":
        sys.exit(install.run_uninstall(args.path))


if __name__ == "__main__":
    main()
