"""
hook.py — Git Pre-Commit Hook Runner
=====================================
Executes staged-file IaC policy checks, staged-file secret detection,
and forensic commit history scanning for the active Git repository.

Public interface:
    run_pre_commit(git_root: Path | str | None = None) -> int
"""

import os
import subprocess
from pathlib import Path

from secure_commit.engine import reporter
from secure_commit.engine.iac_parser import parse_file
from secure_commit.engine.policy_engine import load_policies, run_policy_engine
from secure_commit.engine.secret_scanner import (
    scan_commit_history,
    scan_staged_files,
    scan_text,
)

try:
    import git
except ImportError:
    git = None


def _get_staged_files(repo_root: Path) -> list[str]:
    """Return relative paths of Added, Copied, or Modified files in the index."""
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            capture_output=True,
            text=True,
            cwd=str(repo_root),
        )
        if result.returncode != 0:
            return []
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]
    except FileNotFoundError:
        reporter.print_error("'git' command not found. Ensure Git is installed and in PATH.")
        return []
    except Exception as exc:
        reporter.print_error(f"Could not get staged files: {exc}")
        return []


def run_pre_commit(git_root: Path | str | None = None) -> int:
    """
    Run the pre-commit security checks against staged files and recent history.

    Args:
        git_root: Directory inside the target Git repository. Defaults to
                  $SECURE_COMMIT_GIT_ROOT or the current working directory.

    Returns:
        int: 0 if no blocking violations found, 1 if blocking violations or error.
    """
    if git is None:
        reporter.print_error(
            "GitPython is not available. Reinstall secure-commit or ensure git is installed."
        )
        return 1

    reporter.print_banner()

    start_dir = Path(
        git_root or os.environ.get("SECURE_COMMIT_GIT_ROOT") or Path.cwd()
    ).resolve()

    try:
        repo = git.Repo(start_dir, search_parent_directories=True)
        repo_root = Path(repo.working_tree_dir).resolve()
    except git.InvalidGitRepositoryError:
        reporter.print_error(f"Not inside a Git repository: {start_dir}")
        return 1
    except Exception as exc:
        reporter.print_error(f"Could not open Git repository: {exc}")
        return 1

    try:
        policies = load_policies()
    except FileNotFoundError as exc:
        reporter.print_error(str(exc))
        return 1
    except Exception as exc:
        reporter.print_error(f"Failed to load policy.yaml: {exc}")
        return 1

    settings = policies.get("settings", {})
    history_depth = int(settings.get("history_scan_depth", 50))

    staged_files = _get_staged_files(repo_root)
    if not staged_files:
        print("  Nothing staged for commit. Exiting.\n")
        return 0

    reporter.print_scanning_info(staged_files)

    # 1. IaC Policy Scan on staged files
    iac_findings = []
    for file_str in staged_files:
        file_path = repo_root / file_str
        if not file_path.exists():
            continue
        parsed = parse_file(file_path)
        if parsed is not None:
            iac_findings.extend(run_policy_engine(parsed, policies))

    # 2. Secret Scan on staged blobs (with disk fallback for initial commits)
    secret_patterns = policies.get("secret_patterns", [])
    staged_secret_findings = scan_staged_files(repo, secret_patterns)

    if not staged_secret_findings:
        for file_str in staged_files:
            file_path = repo_root / file_str
            if not file_path.exists():
                continue
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
                staged_secret_findings.extend(
                    scan_text(content, file_str, secret_patterns)
                )
            except Exception:
                continue

    # 3. Forensic History Scan
    reporter.print_history_scan_header(history_depth)
    history_findings = scan_commit_history(repo, secret_patterns, depth=history_depth)

    # 4. Aggregate and report
    all_findings = iac_findings + staged_secret_findings + history_findings
    for finding in all_findings:
        reporter.print_finding(finding)

    blocking = [
        f for f in all_findings if f.get("severity", "").upper() in ("CRITICAL", "HIGH")
    ]
    warnings = [
        f for f in all_findings if f.get("severity", "").upper() in ("MEDIUM", "LOW")
    ]
    reporter.print_summary(blocking, warnings)

    return 1 if blocking else 0


def main() -> int:
    """Entry point for direct invocation."""
    return run_pre_commit()
