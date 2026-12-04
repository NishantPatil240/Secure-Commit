"""
directory_scanner.py — Full Project Scanner
=============================================
Recursively walks a directory tree to find all scannable files,
respecting .gitignore and skipping binary files.

Public interface:
    scan_file(file_path: Path, policies: dict, display_name: str | None = None) -> list[dict]
    scan_directory(root_path: Path, policies: dict) -> list[dict]
    scan_paths(paths: list[Path | str], policies: dict) -> list[dict]
"""
import os
import fnmatch
from pathlib import Path

from secure_commit.engine.iac_parser import parse_file
from secure_commit.engine.policy_engine import run_policy_engine
from secure_commit.engine.utils import should_skip_file
from secure_commit.engine.secret_scanner import scan_text

# Directories to always ignore
DEFAULT_IGNORE_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules", ".idea", ".vscode"
}

def load_gitignore(root_path):
    """Load .gitignore patterns if the file exists."""
    gitignore_path = root_path / ".gitignore"
    patterns = []
    if gitignore_path.exists():
        with open(gitignore_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    if line.endswith("/"):
                        line = line[:-1]
                    if line.startswith("/"):
                        line = line[1:]
                    patterns.append(line)
    return patterns

def is_ignored(path, root_path, gitignore_patterns):
    """Check if a path matches any gitignore pattern or default ignores."""
    try:
        rel_path = path.relative_to(root_path)
    except ValueError:
        return True

    rel_str = str(rel_path).replace("\\", "/")
    
    for part in rel_path.parts:
        if part in DEFAULT_IGNORE_DIRS:
            return True
            
    for pattern in gitignore_patterns:
        if fnmatch.fnmatch(rel_str, pattern) or fnmatch.fnmatch(rel_path.name, pattern):
            return True
        # also check if the pattern matches a directory somewhere in the path
        # e.g. pattern "build" matches "build/foo.txt"
        for i in range(1, len(rel_path.parts)):
            prefix_str = "/".join(rel_path.parts[:i])
            if fnmatch.fnmatch(prefix_str, pattern):
                return True
            
    return False

def scan_file(file_path, policies, display_name=None, scanned_files=None):
    """
    Scan a single file for IaC policy violations and hardcoded secrets.

    Args:
        file_path     (Path | str)       : Path to the file to scan.
        policies      (dict)             : Loaded policy dictionary.
        display_name  (str | None)       : Optional path label shown in findings.
        scanned_files (list[str] | None) : Optional list populated with scanned file labels.

    Returns:
        list[dict]: Findings detected in this file.
    """
    file_path = Path(file_path)
    if not file_path.is_file() or should_skip_file(file_path):
        return []

    label = display_name or str(file_path).replace("\\", "/")
    if scanned_files is not None:
        scanned_files.append(label)

    findings = []

    # 1. IaC Policy Scan
    parsed = parse_file(file_path)
    if parsed is not None:
        parsed["file_path"] = label
        findings.extend(run_policy_engine(parsed, policies))

    # 2. Secret Scan
    secret_patterns = policies.get("secret_patterns", [])
    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_text(content, label, secret_patterns))
    except Exception:
        pass

    return findings


def scan_directory(root_path, policies, scanned_files=None, _seen_files=None):
    """
    Scan all files in root_path (or a single file if root_path is a file).
    """
    root_path = Path(root_path).resolve()
    seen = _seen_files if _seen_files is not None else set()

    if root_path.is_file():
        if root_path in seen:
            return []
        seen.add(root_path)
        return scan_file(
            root_path, policies, display_name=root_path.name, scanned_files=scanned_files
        )

    all_findings = []

    # Store gitignore patterns per directory to inherit them
    dir_patterns = {}

    for dirpath, dirnames, filenames in os.walk(root_path):
        current_dir = Path(dirpath)

        # Load .gitignore if present in current_dir
        local_patterns = load_gitignore(current_dir)

        # Inherit patterns from parent directory
        parent_patterns = []
        if current_dir != root_path and current_dir.parent in dir_patterns:
            parent_patterns = dir_patterns[current_dir.parent]

        combined_patterns = parent_patterns + local_patterns
        dir_patterns[current_dir] = combined_patterns

        # Modify dirnames in-place to prune ignored directories
        dirnames[:] = [d for d in dirnames if not is_ignored(current_dir / d, root_path, combined_patterns)]

        for filename in sorted(filenames):
            file_path = current_dir / filename
            if is_ignored(file_path, root_path, combined_patterns):
                continue

            resolved = file_path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)

            rel_path_str = str(file_path.relative_to(root_path)).replace("\\", "/")
            all_findings.extend(
                scan_file(
                    file_path,
                    policies,
                    display_name=rel_path_str,
                    scanned_files=scanned_files,
                )
            )

    return all_findings


def scan_paths(paths, policies, scanned_files=None):
    """
    Scan one or more file or directory paths without duplicate results.

    Args:
        paths         (list[Path | str]) : Files and/or directories to scan.
        policies      (dict)             : Loaded policy dictionary.
        scanned_files (list[str] | None) : Optional list populated with scanned file labels.

    Returns:
        list[dict]: Aggregated findings across all targets.
    """
    all_findings = []
    cwd = Path.cwd().resolve()
    seen_files = set()

    for raw_path in paths:
        target = Path(raw_path).resolve()
        if target.is_dir():
            all_findings.extend(
                scan_directory(
                    target, policies, scanned_files=scanned_files, _seen_files=seen_files
                )
            )
        elif target.is_file():
            if target in seen_files:
                continue
            seen_files.add(target)
            try:
                label = str(target.relative_to(cwd)).replace("\\", "/")
            except ValueError:
                label = target.name
            all_findings.extend(
                scan_file(
                    target, policies, display_name=label, scanned_files=scanned_files
                )
            )

    return all_findings
