"""
test_cli_global.py — Tests for global CLI, history, hook, and installer behavior
"""

import argparse
import subprocess
from pathlib import Path

from secure_commit.cli import run_history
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
