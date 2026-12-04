"""
test_cli_global.py — Tests for global CLI, history, hook, and installer behavior
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

import pytest

from secure_commit.cli import main, run_history, run_scan
from secure_commit.engine.policy_engine import load_policies
from secure_commit.hook import run_pre_commit
from secure_commit.installer import run_install, run_uninstall


def _init_temp_git_repo(repo_dir: Path) -> None:
    """Initialize a temporary Git repo with local user config for testing."""
    subprocess.run(["git", "init"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
    )


def test_load_policies_bundled_default():
    """Calling load_policies() with no args must load bundled policy.yaml."""
    policies = load_policies()
    assert isinstance(policies, dict)
    assert "docker_policies" in policies
    assert "aws_policies" in policies
    assert "secret_patterns" in policies


def test_history_empty_repo_exits_cleanly(tmp_path):
    """run_history on a fresh git repo with 0 commits must exit 0 cleanly."""
    _init_temp_git_repo(tmp_path)
    args = argparse.Namespace(path=str(tmp_path), depth=10, format="json")
    assert run_history(args) == 0


def test_history_detects_committed_secret_in_external_repo(tmp_path):
    """run_history must inspect the external target repo, not package dir."""
    _init_temp_git_repo(tmp_path)
    secret_file = tmp_path / "app.py"
    secret_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "initial commit", "--no-verify"],
        cwd=str(tmp_path),
        check=True,
        capture_output=True,
    )

    args = argparse.Namespace(path=str(tmp_path), depth=5, format="json")
    assert run_history(args) == 1

    # Even after deleting the secret in a second commit ("ghost secret"), history must catch it
    secret_file.write_text("# cleaned\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "remove secret", "--no-verify"],
        cwd=str(tmp_path),
        check=True,
        capture_output=True,
    )
    assert run_history(args) == 1


def test_install_backs_up_existing_hook_and_uninstalls(tmp_path):
    """run_install creates pre-commit hook, backs up custom hooks, and uninstalls cleanly."""
    _init_temp_git_repo(tmp_path)
    hooks_dir = tmp_path / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    existing_hook = hooks_dir / "pre-commit"
    existing_hook.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")

    assert run_install(tmp_path) == 0
    assert existing_hook.exists()
    assert (hooks_dir / "pre-commit.backup").exists()
    assert "Secure-Commit Pre-Commit Hook" in existing_hook.read_text(encoding="utf-8")

    assert run_uninstall(tmp_path) == 0
    assert not existing_hook.exists()
    assert not (hooks_dir / "pre-commit.cmd").exists()


def test_run_pre_commit_blocks_secret_and_passes_clean(tmp_path):
    """run_pre_commit must return 1 for staged secrets and 0 for clean staged files."""
    _init_temp_git_repo(tmp_path)

    clean_file = tmp_path / "main.py"
    clean_file.write_text("print('hello world')\n", encoding="utf-8")
    subprocess.run(["git", "add", "main.py"], cwd=str(tmp_path), check=True, capture_output=True)
    assert run_pre_commit(tmp_path) == 0

    bad_file = tmp_path / "secrets.py"
    bad_file.write_text('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    subprocess.run(["git", "add", "secrets.py"], cwd=str(tmp_path), check=True, capture_output=True)
    assert run_pre_commit(tmp_path) == 1


def test_scan_single_and_multiple_files(tmp_path, capsys):
    """scan must accept 1 or multiple file paths (like cron-job.yml namespace.yml pod.yml)."""
    f1 = tmp_path / "cron-job.yml"
    f2 = tmp_path / "namespace.yml"
    f3 = tmp_path / "pod.yml"

    f1.write_text("apiVersion: batch/v1\nkind: CronJob\n", encoding="utf-8")
    f2.write_text("apiVersion: v1\nkind: Namespace\n", encoding="utf-8")
    f3.write_text('env_key: "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")

    # Single clean file
    assert run_scan(argparse.Namespace(paths=[str(f1)], format="json")) == 0
    capsys.readouterr()

    # Single file with secret
    assert run_scan(argparse.Namespace(paths=[str(f3)], format="json")) == 1
    out = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "SEC-001" for f in out["findings"])

    # Multiple explicit files via CLI main()
    old_argv = sys.argv
    try:
        sys.argv = ["secure-commit", "scan", str(f1), str(f2), str(f3), "--format", "json"]
        with pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 1
    finally:
        sys.argv = old_argv

    multi_out = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "SEC-001" for f in multi_out["findings"])


def test_scan_missing_file_returns_error(tmp_path):
    """Scanning a non-existent path must return exit code 1."""
    missing = tmp_path / "does_not_exist.yml"
    assert run_scan(argparse.Namespace(paths=[str(missing)], format="json")) == 1


def test_scan_ansi_lists_scanned_files_and_skips_binaries(tmp_path, capsys):
    """ANSI scan output must list scanned files and skip binary files."""
    (tmp_path / "cron-job.yml").write_text("kind: CronJob\n", encoding="utf-8")
    (tmp_path / "namespace.yml").write_text("kind: Namespace\n", encoding="utf-8")
    (tmp_path / "pod.yml").write_text("kind: Pod\n", encoding="utf-8")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n")

    rc = run_scan(
        argparse.Namespace(paths=[str(tmp_path), str(tmp_path / "pod.yml")], format="ansi", verbose=False)
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Scanned 3 file(s):" in out
    assert "cron-job.yml" in out
    assert "namespace.yml" in out
    assert out.count("pod.yml") == 1
    assert "logo.png" not in out


def test_scan_ansi_truncates_large_repo_unless_verbose(tmp_path, capsys):
    """Directories with >25 files truncate at 20 unless --verbose is passed."""
    for i in range(30):
        (tmp_path / f"file_{i:02d}.py").write_text(f"x = {i}\n", encoding="utf-8")

    assert run_scan(argparse.Namespace(paths=[str(tmp_path)], format="ansi", verbose=False)) == 0
    out_default = capsys.readouterr().out
    assert "Scanned 30 file(s):" in out_default
    assert "... and 10 more file(s) (use --verbose to list all)" in out_default
    assert "file_29.py" not in out_default

    assert run_scan(argparse.Namespace(paths=[str(tmp_path)], format="ansi", verbose=True)) == 0
    out_verbose = capsys.readouterr().out
    assert "Scanned 30 file(s):" in out_verbose
    assert "file_29.py" in out_verbose


def test_scan_empty_directory_reports_no_scannable_files(tmp_path, capsys):
    """Empty directory must report no scannable files instead of ALL CLEAR."""
    assert run_scan(argparse.Namespace(paths=[str(tmp_path)], format="ansi", verbose=False)) == 0
    out = capsys.readouterr().out
    assert "No scannable files found" in out


def test_scan_ansi_summary_uses_scan_messages_not_git_commit(tmp_path, capsys):
    """Manual scan must show scan-specific summary, not 'Commit approved' / 'COMMIT BLOCKED'."""
    clean_file = tmp_path / "clean.py"
    clean_file.write_text("x = 1\n", encoding="utf-8")
    assert run_scan(argparse.Namespace(paths=[str(clean_file)], format="ansi", verbose=False)) == 0
    pass_out = capsys.readouterr().out
    assert "Scan complete. No blocking security issues detected." in pass_out
    assert "Commit approved" not in pass_out

    bad_file = tmp_path / "bad.py"
    bad_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    assert run_scan(argparse.Namespace(paths=[str(bad_file)], format="ansi", verbose=False)) == 1
    fail_out = capsys.readouterr().out
    assert "SCAN FAILED" in fail_out
    assert "COMMIT BLOCKED" not in fail_out
