# Secure-Commit

**Secure-Commit** is a deterministic, offline-first Git pre-commit hook engine and CLI scanner. It intercepts the developer's commit workflow *before* any code leaves the local machine, applying two classes of checks simultaneously:

1. **Secret Detection** — Regex/DFA-based and Shannon entropy scanning of staged files and Git history for leaked credentials.
2. **IaC Policy Enforcement** — YAML-driven policy engine that parses Terraform (`.tf`) and Dockerfiles against CIS/OWASP/AWS Well-Architected rules.

## Prerequisites

- **Python 3.9+**
- **Git CLI (`git`)** installed and available on your system `PATH` (required by GitPython and pre-commit hooks).

## Installation

### Global CLI Install (Recommended — No `git clone` Required)

Install directly from GitHub on Linux, macOS, or Windows:

```bash
# Recommended on modern Linux (Ubuntu 23.04+, Debian 12+) and macOS:
pipx install git+https://github.com/NishantPatil240/Secure-Commit.git

# Or with pip (inside a virtual environment or user environment):
pip install --user git+https://github.com/NishantPatil240/Secure-Commit.git
```

Once installed, `secure-commit` is available globally in any directory.

### Wire the Pre-Commit Hook in Any Repository

Navigate to any Git repository and run:

```bash
secure-commit install
```

To remove the hook from a repository:

```bash
secure-commit uninstall
```

### Usage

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
