# Secure-Commit

**Secure-Commit** is a deterministic, offline-first Git pre-commit hook engine and CLI scanner. It intercepts the developer's commit workflow *before* any code leaves the local machine, applying two classes of checks simultaneously:

1. **Secret Detection** — Regex/DFA-based and Shannon entropy scanning of staged files and Git history for leaked credentials.
2. **IaC Policy Enforcement** — YAML-driven policy engine that parses Terraform (`.tf`) and Dockerfiles against CIS/OWASP/AWS Well-Architected rules.

## Prerequisites

- **Python 3.9+**
- **Git CLI (`git`)** installed and available on your system `PATH` (required by GitPython and pre-commit hooks).

## Installation (No `git clone` Required)

Install Secure-Commit directly from GitHub as a global CLI tool on your OS:

### Windows (PowerShell or CMD)

1. Verify Python 3.9+ and Git are installed:
   ```powershell
   python --version
   git --version
   ```
2. Install globally using `pip`:
   ```powershell
   pip install git+https://github.com/NishantPatil240/Secure-Commit.git
   ```
3. Verify the installation from any directory:
   ```powershell
   secure-commit --version
   secure-commit --help
   ```
   *(If `secure-commit` is not recognized, open a new PowerShell window or ensure Python's `Scripts` folder is in your `PATH`.)*

### Linux (Ubuntu / Debian / WSL / Fedora)

Modern Linux distributions protect system Python from global `pip install` (`externally-managed-environment`), so **`pipx`** is the recommended installer:

1. Install `pipx` and `git` (if not already installed):
   ```bash
   # Ubuntu / Debian / WSL:
   sudo apt update && sudo apt install -y pipx git
   pipx ensurepath
   source ~/.bashrc
   ```
   *(On Fedora/RHEL: `sudo dnf install -y pipx git && pipx ensurepath && source ~/.bashrc`)*
2. Install Secure-Commit globally:
   ```bash
   pipx install git+https://github.com/NishantPatil240/Secure-Commit.git
   ```
3. Verify from any directory:
   ```bash
   which secure-commit
   secure-commit --version
   secure-commit --help
   ```

### macOS (Terminal)

1. Ensure Git and `pipx` are available:
   ```bash
   brew install pipx git
   pipx ensurepath
   source ~/.zshrc
   ```
   *(If you don't use Homebrew: `python3 -m pip install --user pipx && python3 -m pipx ensurepath`)*
2. Install Secure-Commit globally:
   ```bash
   pipx install git+https://github.com/NishantPatil240/Secure-Commit.git
   ```
3. Verify from any directory:
   ```bash
   which secure-commit
   secure-commit --version
   ```

### Updating or Removing the Global CLI Tool

```bash
# Update to latest GitHub version:
pip install --upgrade --force-reinstall git+https://github.com/NishantPatil240/Secure-Commit.git   # Windows
pipx install --force git+https://github.com/NishantPatil240/Secure-Commit.git                      # Linux / macOS

# Remove the CLI tool completely from your system:
pip uninstall secure-commit     # Windows
pipx uninstall secure-commit    # Linux / macOS
```

### Developer Setup (Local Clone & Tests)

If you want to modify the source code or run the automated test suite:

```bash
git clone https://github.com/NishantPatil240/Secure-Commit.git
cd Secure-Commit
pip install -e ".[dev]"
pytest -v
```

---

## Quick Start & Usage

### 1. Wire the Pre-Commit Hook in Any Repository

Navigate to any Git repository and run:

```bash
secure-commit install
```

This wires `.git/hooks/pre-commit` inside **that repository** so `git commit` automatically blocks hardcoded secrets and IaC misconfigurations.

To remove only the pre-commit hook from a repository (without uninstalling the CLI tool):

```bash
secure-commit uninstall
```

### 2. CLI Commands

```bash
secure-commit scan .                     # Scan current directory
secure-commit scan file1.yml file2.tf    # Scan multiple specific files
secure-commit scan . --verbose           # List all scanned files in large repos
secure-commit scan . --format json       # Output findings in JSON format
secure-commit history --depth 50         # Scan last 50 commits for ghost secrets
secure-commit --version                  # Show installed version
```

*(Legacy clone workflow: if you cloned the repository manually, `python install.py` also works.)*

## Features

- **Zero Network Calls:** Completely offline during scanning. No external DB downloads.
- **Git History Scan:** Detects "ghost secrets" hidden in your last 50 commits.
- **YAML Policy Engine:** Built-in rules live in `src/secure_commit/engine/policy.yaml`. No code changes needed to add new rules.
- **Cross-Platform:** Works on Linux, macOS, and Windows (Git Bash/CMD/PowerShell).

## Adding Rule Exceptions

If you encounter a false positive, you can suppress secret detection on a specific line by adding a comment with `# nosec`.

```python
# Suppress all secret findings on this line
dummy_password = "test_password_123" # nosec

# Suppress a specific rule ID
fake_key = "AKIAIOSFODNN7EXAMPLE" # nosec SEC-001
```

## Available Policies

By default, Secure-Commit enforces 25 rules based on OWASP Top 10, CIS Benchmarks, and AWS Well-Architected Framework:

- **Docker:** Blocks `root` user, exposed port 22, `:latest` tags, privileged mode, and secrets in `ENV` or `COPY`.
- **Terraform/AWS:** Blocks public S3 buckets, open SSH (0.0.0.0/0), unencrypted RDS/EBS, and IAM wildcard admin policies.
- **Secrets:** Blocks AWS keys, Stripe tokens, GitHub PATs, private keys, Google Cloud API keys, Slack tokens, and high-entropy random strings.
