# ghaaudit

**GitHub Actions workflow security auditor. Zero dependencies.**

Scan your `.github/workflows/` for security issues: unpinned actions, script injection, overly permissive tokens, dangerous triggers, and more — without installing Go, Node, or any dependencies.

```bash
$ ghaaudit .github/workflows/ci.yml

🔴 ERRORS (3)
  [GA001] Action not pinned to SHA: some-org/deploy@main
  [GA002] Script injection: ${{ github.event.pull_request.title }}
  [GA004] pull_request_target with PR checkout

🟡 WARNINGS (2)
  [GA003] No permissions declared
  [GA005] Secret used directly in run: ${{ secrets.API_KEY }}

Grade: F (25/100)
```

## Why?

GitHub Actions is a massive attack surface. [Legit Security](https://www.legitsecurity.com/blog/github-privilege-escalation-vulnerability), [Cycode](https://cycode.com/blog/github-actions-vulnerabilities/), and GitHub's own [security lab](https://securitylab.github.com/resources/github-actions-untrusted-input/) have documented real supply chain attacks via misconfigured workflows.

**actionlint** exists but it's written in Go. **ghaaudit** is a single Python file with zero dependencies, focused specifically on **security** (not syntax checking).

## Installation

```bash
curl -O https://raw.githubusercontent.com/kriskimmerle/ghaaudit/main/ghaaudit.py
chmod +x ghaaudit.py
```

## Usage

```bash
# Scan a workflow file
ghaaudit .github/workflows/ci.yml

# Auto-detect .github/workflows/
ghaaudit

# Scan a directory
ghaaudit --scan-dir .github/workflows/

# CI mode: exit 1 if grade below B
ghaaudit --check B

# JSON output
ghaaudit --format json .github/workflows/ci.yml

# Show fix suggestions
ghaaudit --verbose .github/workflows/ci.yml

# Ignore specific rules
ghaaudit --ignore GA007 .github/workflows/ci.yml

# List all rules
ghaaudit --list-rules
```

## Rules (10)

| Rule | Severity | Description |
|------|----------|-------------|
| GA001 | ERROR | Unpinned third-party action (not SHA-pinned) |
| GA002 | ERROR | Script injection via attacker-controlled expressions in `run:` |
| GA003 | WARNING | No permissions declared / overly permissive permissions |
| GA004 | ERROR | `pull_request_target` trigger (write access to base repo) |
| GA005 | WARNING | Secrets used directly in `run:` blocks (log leakage) |
| GA006 | WARNING | `workflow_dispatch` inputs in `run:` without sanitization |
| GA007 | INFO | `-latest` runner (may change unexpectedly) |
| GA008 | WARNING | GITHUB_TOKEN or secrets passed to third-party actions |
| GA009 | INFO | Self-hosted runner detected (persistence risks) |
| GA010 | ERROR | Artifact upload of entire workspace |

### GA002: Script Injection (Critical)

The most dangerous vulnerability. When attacker-controlled data like `${{ github.event.pull_request.title }}` is used in a `run:` block, an attacker can inject shell commands by crafting a malicious PR title.

**15 attacker-controlled contexts detected:**
- `github.event.issue.title/body`
- `github.event.pull_request.title/body`
- `github.event.comment.body`
- `github.event.commits.*.message`
- `github.head_ref`
- `github.event.inputs.*` (workflow_dispatch)
- And more

**Fix:** Always pass expressions as environment variables:
```yaml
# ❌ Vulnerable
- run: echo "${{ github.event.issue.title }}"

# ✅ Safe
- env:
    TITLE: ${{ github.event.issue.title }}
  run: echo "$TITLE"
```

## Grading

| Grade | Score | Meaning |
|-------|-------|---------|
| A | 90-100 | Secure workflow |
| B | 80-89 | Minor issues |
| C | 70-79 | Some security concerns |
| D | 60-69 | Multiple issues |
| F | <60 | Serious security problems |

## CI Integration

```yaml
# Add to your workflow to audit itself!
- name: Security audit
  run: |
    curl -sO https://raw.githubusercontent.com/kriskimmerle/ghaaudit/main/ghaaudit.py
    python3 ghaaudit.py --check B .github/workflows/
```

## How It Works

ghaaudit includes a lightweight line-based parser for GitHub Actions workflow YAML — no PyYAML or other dependencies needed. It extracts the security-relevant structure (triggers, permissions, steps, `uses:`, `run:`) and applies security rules against them.

## Requirements

- Python 3.10+
- No dependencies

## License

MIT
