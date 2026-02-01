#!/usr/bin/env python3
"""ghaaudit - GitHub Actions Workflow Security Auditor.

Scan GitHub Actions workflow files for security issues: unpinned actions,
script injection, overly permissive tokens, dangerous triggers, and more.
Zero dependencies — stdlib only. No YAML library required.

Usage:
    ghaaudit .github/workflows/ci.yml
    ghaaudit --scan-dir .github/workflows/
    ghaaudit --format json .github/workflows/*.yml
    ghaaudit --check B .github/workflows/
    ghaaudit --list-rules
"""

from __future__ import annotations

__version__ = "1.0.0"

import argparse
import glob
import json
import os
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Severity & scoring
# ---------------------------------------------------------------------------

class Severity(Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


SEVERITY_WEIGHT = {Severity.ERROR: 15, Severity.WARNING: 5, Severity.INFO: 2}


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    line: int
    title: str
    message: str
    fix: str = ""

    def to_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "line": self.line,
            "title": self.title,
            "message": self.message,
        }
        if self.fix:
            d["fix"] = self.fix
        return d


# ---------------------------------------------------------------------------
# Lightweight workflow parser (no YAML library)
# ---------------------------------------------------------------------------

@dataclass
class WorkflowStep:
    line: int
    name: str = ""
    uses: str = ""
    run: str = ""
    run_line: int = 0
    env: dict[str, str] = field(default_factory=dict)
    with_: dict[str, str] = field(default_factory=dict)
    if_: str = ""


@dataclass
class WorkflowJob:
    line: int
    job_id: str
    runs_on: str = ""
    permissions: dict[str, str] = field(default_factory=dict)
    environment: str = ""
    steps: list[WorkflowStep] = field(default_factory=list)
    if_: str = ""


@dataclass
class Workflow:
    name: str = ""
    triggers: list[str] = field(default_factory=list)
    trigger_lines: dict[str, int] = field(default_factory=dict)
    permissions: dict[str, str] = field(default_factory=dict)
    permissions_line: int = 0
    env: dict[str, str] = field(default_factory=dict)
    jobs: list[WorkflowJob] = field(default_factory=list)


def _indent_level(line: str) -> int:
    """Return the number of leading spaces."""
    return len(line) - len(line.lstrip())


def _strip_comment(line: str) -> str:
    """Remove inline YAML comments (naive — doesn't handle strings)."""
    # Only strip # that's preceded by whitespace or at start
    idx = 0
    in_quote = None
    for i, ch in enumerate(line):
        if ch in ("'", '"') and in_quote is None:
            in_quote = ch
        elif ch == in_quote:
            in_quote = None
        elif ch == '#' and in_quote is None and (i == 0 or line[i-1] in (' ', '\t')):
            return line[:i].rstrip()
    return line.rstrip()


def _unquote(s: str) -> str:
    """Remove surrounding quotes from a YAML value."""
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def parse_workflow(content: str) -> Workflow:
    """Parse a GHA workflow file using line-based analysis.

    This is NOT a full YAML parser. It handles the specific patterns
    found in GitHub Actions workflow files.
    """
    wf = Workflow()
    lines = content.splitlines()
    n = len(lines)

    def get_val(line: str) -> str:
        """Get value after first colon."""
        idx = line.find(":")
        if idx < 0:
            return ""
        return _unquote(_strip_comment(line[idx+1:]))

    def collect_block(start: int, base_indent: int) -> tuple[str, int]:
        """Collect a multiline block (for run: |)."""
        parts = []
        i = start
        while i < n:
            raw = lines[i]
            if not raw.strip() or raw.strip().startswith("#"):
                parts.append("")
                i += 1
                continue
            ind = _indent_level(raw)
            if ind <= base_indent and raw.strip():
                break
            parts.append(raw)
            i += 1
        return "\n".join(parts), i

    def collect_mapping(start: int, base_indent: int) -> tuple[dict[str, str], int]:
        """Collect a simple key: value mapping block."""
        mapping = {}
        i = start
        while i < n:
            raw = lines[i]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                i += 1
                continue
            ind = _indent_level(raw)
            if ind <= base_indent and stripped:
                break
            if ":" in stripped:
                k, _, v = stripped.partition(":")
                mapping[k.strip()] = _unquote(v.strip())
            i += 1
        return mapping, i

    # --- Top-level parsing ---
    i = 0
    while i < n:
        raw = lines[i]
        stripped = raw.strip()

        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        ind = _indent_level(raw)

        # Top-level keys (indent 0)
        if ind == 0 and ":" in stripped:
            key = stripped.split(":")[0].strip()

            if key == "name":
                wf.name = get_val(stripped)
                i += 1

            elif key in ("on", "true"):
                # 'on' key — YAML may parse as boolean, but we look for it
                # Handle: on: push, on: [push, pull_request], or on:\n  push:\n  ...
                val = get_val(stripped)
                trigger_start_line = i + 1
                if val:
                    # Inline: on: push or on: [push, pull_request]
                    if val.startswith("["):
                        triggers = [t.strip().strip("'\"") for t in val.strip("[]").split(",")]
                    else:
                        triggers = [val]
                    for t in triggers:
                        wf.triggers.append(t)
                        wf.trigger_lines[t] = i + 1
                    i += 1
                else:
                    # Block form
                    i += 1
                    while i < n:
                        raw2 = lines[i]
                        stripped2 = raw2.strip()
                        if not stripped2 or stripped2.startswith("#"):
                            i += 1
                            continue
                        ind2 = _indent_level(raw2)
                        if ind2 <= 0 and stripped2:
                            break
                        # Trigger name
                        if ":" in stripped2:
                            t = stripped2.split(":")[0].strip()
                            wf.triggers.append(t)
                            wf.trigger_lines[t] = i + 1
                        i += 1

            elif key == "permissions":
                val = get_val(stripped)
                wf.permissions_line = i + 1
                if val:
                    # Single value: permissions: read-all
                    wf.permissions = {"_all": val}
                    i += 1
                else:
                    i += 1
                    wf.permissions, i = collect_mapping(i, 0)

            elif key == "env":
                i += 1
                wf.env, i = collect_mapping(i, 0)

            elif key == "jobs":
                i += 1
                # Parse jobs
                while i < n:
                    raw2 = lines[i]
                    stripped2 = raw2.strip()
                    if not stripped2 or stripped2.startswith("#"):
                        i += 1
                        continue
                    ind2 = _indent_level(raw2)
                    if ind2 <= 0 and stripped2:
                        break
                    # Job ID (indent=2, has colon)
                    if ind2 == 2 and ":" in stripped2 and not stripped2.startswith("-"):
                        job_id = stripped2.split(":")[0].strip()
                        job = WorkflowJob(line=i+1, job_id=job_id)
                        i += 1
                        # Parse job body
                        while i < n:
                            raw3 = lines[i]
                            stripped3 = raw3.strip()
                            if not stripped3 or stripped3.startswith("#"):
                                i += 1
                                continue
                            ind3 = _indent_level(raw3)
                            if ind3 <= 2 and stripped3:
                                break
                            if ind3 == 4 and ":" in stripped3:
                                jkey = stripped3.split(":")[0].strip()
                                jval = get_val(stripped3)

                                if jkey == "runs-on":
                                    job.runs_on = jval
                                    i += 1
                                elif jkey == "if":
                                    job.if_ = jval
                                    i += 1
                                elif jkey == "environment":
                                    job.environment = jval
                                    i += 1
                                elif jkey == "permissions":
                                    if jval:
                                        job.permissions = {"_all": jval}
                                        i += 1
                                    else:
                                        i += 1
                                        job.permissions, i = collect_mapping(i, 4)
                                elif jkey == "steps":
                                    i += 1
                                    # Parse steps
                                    while i < n:
                                        raw4 = lines[i]
                                        stripped4 = raw4.strip()
                                        if not stripped4 or stripped4.startswith("#"):
                                            i += 1
                                            continue
                                        ind4 = _indent_level(raw4)
                                        if ind4 <= 4 and stripped4 and not stripped4.startswith("-"):
                                            break
                                        if stripped4.startswith("- "):
                                            step = WorkflowStep(line=i+1)
                                            # First line of step
                                            first_kv = stripped4[2:].strip()
                                            if ":" in first_kv:
                                                sk = first_kv.split(":")[0].strip()
                                                sv = get_val(first_kv)
                                                if sk == "name":
                                                    step.name = sv
                                                elif sk == "uses":
                                                    step.uses = sv
                                                elif sk == "run":
                                                    if sv and sv != "|" and sv != ">":
                                                        step.run = sv
                                                        step.run_line = i + 1
                                                    else:
                                                        step.run_line = i + 1
                                                        i += 1
                                                        block, i = collect_block(i, _indent_level(raw4) + 2)
                                                        step.run = block
                                                        job.steps.append(step)
                                                        continue
                                                elif sk == "if":
                                                    step.if_ = sv
                                            i += 1
                                            # Rest of step properties
                                            step_base = ind4 + 2
                                            while i < n:
                                                raw5 = lines[i]
                                                stripped5 = raw5.strip()
                                                if not stripped5 or stripped5.startswith("#"):
                                                    i += 1
                                                    continue
                                                ind5 = _indent_level(raw5)
                                                if ind5 < step_base and stripped5:
                                                    break
                                                if ind5 == step_base and ":" in stripped5:
                                                    sk = stripped5.split(":")[0].strip()
                                                    sv = get_val(stripped5)
                                                    if sk == "name":
                                                        step.name = sv
                                                    elif sk == "uses":
                                                        step.uses = sv
                                                    elif sk == "if":
                                                        step.if_ = sv
                                                    elif sk == "run":
                                                        if sv and sv != "|" and sv != ">":
                                                            step.run = sv
                                                            step.run_line = i + 1
                                                        else:
                                                            step.run_line = i + 1
                                                            i += 1
                                                            block, i = collect_block(i, step_base)
                                                            step.run = block
                                                            continue
                                                    elif sk == "env":
                                                        i += 1
                                                        step.env, i = collect_mapping(i, step_base)
                                                        continue
                                                    elif sk == "with":
                                                        i += 1
                                                        step.with_, i = collect_mapping(i, step_base)
                                                        continue
                                                i += 1
                                            job.steps.append(step)
                                        else:
                                            i += 1
                                else:
                                    i += 1
                            else:
                                i += 1
                        wf.jobs.append(job)
                    else:
                        i += 1
            else:
                i += 1
        else:
            i += 1

    return wf


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

RULES: dict[str, dict] = {}


def rule(rule_id: str, severity: Severity, title: str):
    def decorator(fn):
        RULES[rule_id] = {"id": rule_id, "severity": severity, "title": title, "fn": fn}
        return fn
    return decorator


# ---------------------------------------------------------------------------
# Security rules
# ---------------------------------------------------------------------------

# SHA pattern: 40-char hex (full SHA) or SHA-like suffixed versions
SHA_RE = re.compile(r"@[0-9a-f]{40}\b")
# Pinned version tag: @v1.2.3 or @v1 (still not a SHA)
VERSION_TAG_RE = re.compile(r"@v?\d+(\.\d+)*$")

# Dangerous expression contexts in run: blocks
EXPRESSION_RE = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")

# Contexts that are attacker-controlled
DANGEROUS_CONTEXTS = [
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.pages.*.page_name",
    "github.event.commits.*.message",
    "github.event.commits.*.author.email",
    "github.event.commits.*.author.name",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.head_ref",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
    "github.event.inputs.",  # workflow_dispatch inputs
]


@rule("GA001", Severity.ERROR, "Unpinned third-party action")
def check_unpinned_actions(wf: Workflow, findings: list[Finding]):
    """Check for actions not pinned to a full commit SHA."""
    for job in wf.jobs:
        for step in job.steps:
            if not step.uses:
                continue
            uses = step.uses
            # Skip local actions (./path) and docker:// refs
            if uses.startswith("./") or uses.startswith("docker://"):
                continue
            # Official GitHub actions (actions/*)
            is_official = uses.split("@")[0].startswith("actions/")
            # Check if pinned to SHA
            if SHA_RE.search(uses):
                continue  # Properly pinned
            # Has version tag but not SHA
            if "@" in uses:
                ref = uses.split("@")[1]
                severity = Severity.WARNING if is_official else Severity.ERROR
                findings.append(Finding(
                    rule_id="GA001",
                    severity=severity,
                    line=step.line,
                    title=f"Action not pinned to SHA: {uses}",
                    message=f"Tag '@{ref}' is mutable. A compromised tag could execute arbitrary code.",
                    fix=f"Pin to full commit SHA: {uses.split('@')[0]}@<sha>  # {ref}",
                ))
            else:
                findings.append(Finding(
                    rule_id="GA001",
                    severity=Severity.ERROR,
                    line=step.line,
                    title=f"Action has no version pin: {uses}",
                    message="Using an action without any version reference. Defaults to HEAD.",
                    fix=f"Pin to a SHA: {uses}@<sha>",
                ))


@rule("GA002", Severity.ERROR, "Script injection via expressions")
def check_script_injection(wf: Workflow, findings: list[Finding]):
    """Check for attacker-controlled expressions in run: blocks."""
    for job in wf.jobs:
        for step in job.steps:
            if not step.run:
                continue
            for m in EXPRESSION_RE.finditer(step.run):
                expr = m.group(1)
                for dangerous in DANGEROUS_CONTEXTS:
                    if dangerous.endswith("."):
                        if expr.startswith(dangerous):
                            findings.append(Finding(
                                rule_id="GA002",
                                severity=Severity.ERROR,
                                line=step.run_line or step.line,
                                title=f"Script injection: ${{{{ {expr} }}}}",
                                message=f"'{expr}' is attacker-controlled. An attacker can inject arbitrary commands via this expression.",
                                fix=f"Use an environment variable instead:\n  env:\n    VALUE: ${{{{ {expr} }}}}\n  run: echo \"$VALUE\"",
                            ))
                            break
                    elif expr == dangerous or expr.startswith(dangerous + "."):
                        findings.append(Finding(
                            rule_id="GA002",
                            severity=Severity.ERROR,
                            line=step.run_line or step.line,
                            title=f"Script injection: ${{{{ {expr} }}}}",
                            message=f"'{expr}' is attacker-controlled. An attacker can inject arbitrary commands.",
                            fix=f"Use an environment variable instead:\n  env:\n    VALUE: ${{{{ {expr} }}}}\n  run: echo \"$VALUE\"",
                        ))
                        break


@rule("GA003", Severity.WARNING, "Overly permissive permissions")
def check_permissions(wf: Workflow, findings: list[Finding]):
    """Check for overly broad token permissions."""
    # Check top-level permissions
    if not wf.permissions and not any(j.permissions for j in wf.jobs):
        findings.append(Finding(
            rule_id="GA003",
            severity=Severity.WARNING,
            line=1,
            title="No permissions declared",
            message="Without explicit permissions, the GITHUB_TOKEN gets default (possibly write) access.",
            fix="Add top-level: permissions: read-all\nThen grant write only where needed.",
        ))
    elif wf.permissions:
        if wf.permissions.get("_all") == "write-all":
            findings.append(Finding(
                rule_id="GA003",
                severity=Severity.ERROR,
                line=wf.permissions_line,
                title="permissions: write-all grants full write access",
                message="The GITHUB_TOKEN has write access to all scopes. Follow least privilege.",
                fix="Set specific permissions:\n  permissions:\n    contents: read\n    pull-requests: write",
            ))
        # Check individual write perms
        for scope, level in wf.permissions.items():
            if scope == "_all":
                continue
            if level == "write" and scope in ("contents", "packages", "actions", "security-events"):
                findings.append(Finding(
                    rule_id="GA003",
                    severity=Severity.INFO,
                    line=wf.permissions_line,
                    title=f"Write permission on '{scope}'",
                    message=f"Token has write access to '{scope}'. Verify this is necessary.",
                    fix=f"Set to 'read' if write is not required: {scope}: read",
                ))

    # Check job-level
    for job in wf.jobs:
        if job.permissions.get("_all") == "write-all":
            findings.append(Finding(
                rule_id="GA003",
                severity=Severity.ERROR,
                line=job.line,
                title=f"Job '{job.job_id}': permissions: write-all",
                message="Job has full write access to all scopes.",
                fix="Restrict to specific scopes.",
            ))


@rule("GA004", Severity.ERROR, "Dangerous pull_request_target trigger")
def check_pull_request_target(wf: Workflow, findings: list[Finding]):
    """Check for pull_request_target which runs with write access on PR code."""
    if "pull_request_target" in wf.triggers:
        line = wf.trigger_lines.get("pull_request_target", 1)
        # Check if any step checks out PR code
        has_checkout = False
        for job in wf.jobs:
            for step in job.steps:
                if "actions/checkout" in step.uses:
                    ref = step.with_.get("ref", "")
                    if "pull_request" in ref.lower() or "head" in ref.lower() or "event" in ref.lower():
                        has_checkout = True

        if has_checkout:
            findings.append(Finding(
                rule_id="GA004",
                severity=Severity.ERROR,
                line=line,
                title="pull_request_target with PR checkout",
                message="pull_request_target runs with write token on the BASE repo. "
                        "Checking out and running PR code gives attackers write access.",
                fix="Use pull_request trigger instead, or don't checkout/run PR code.",
            ))
        else:
            findings.append(Finding(
                rule_id="GA004",
                severity=Severity.WARNING,
                line=line,
                title="pull_request_target trigger used",
                message="pull_request_target has write access. Ensure you never checkout/execute PR code.",
                fix="Prefer pull_request trigger when possible.",
            ))


@rule("GA005", Severity.WARNING, "Secrets in environment variables")
def check_secrets_in_env(wf: Workflow, findings: list[Finding]):
    """Check for secrets passed as step-level environment variables (info only)."""
    # This is a best-practice check — secrets in env are actually the right way,
    # but we flag secrets used directly in run: expressions
    for job in wf.jobs:
        for step in job.steps:
            if not step.run:
                continue
            for m in EXPRESSION_RE.finditer(step.run):
                expr = m.group(1)
                if expr.startswith("secrets."):
                    findings.append(Finding(
                        rule_id="GA005",
                        severity=Severity.WARNING,
                        line=step.run_line or step.line,
                        title=f"Secret used directly in run: ${{{{ {expr} }}}}",
                        message="Secrets in run: blocks can leak via debug logs or error messages.",
                        fix=f"Pass as env variable:\n  env:\n    MY_SECRET: ${{{{ {expr} }}}}\n  run: echo \"$MY_SECRET\"",
                    ))


@rule("GA006", Severity.WARNING, "workflow_dispatch without input validation")
def check_workflow_dispatch(wf: Workflow, findings: list[Finding]):
    """Check if workflow_dispatch inputs are used in run: without sanitization."""
    if "workflow_dispatch" not in wf.triggers:
        return
    for job in wf.jobs:
        for step in job.steps:
            if not step.run:
                continue
            for m in EXPRESSION_RE.finditer(step.run):
                expr = m.group(1)
                if "github.event.inputs." in expr:
                    findings.append(Finding(
                        rule_id="GA006",
                        severity=Severity.WARNING,
                        line=step.run_line or step.line,
                        title=f"Dispatch input in run: ${{{{ {expr} }}}}",
                        message="Manual dispatch inputs used in run: can be exploited for injection.",
                        fix="Use environment variable and validate/sanitize the input.",
                    ))


@rule("GA007", Severity.INFO, "Default runner (latest)")
def check_runner_latest(wf: Workflow, findings: list[Finding]):
    """Flag use of -latest runners which may change unexpectedly."""
    for job in wf.jobs:
        if "-latest" in job.runs_on:
            findings.append(Finding(
                rule_id="GA007",
                severity=Severity.INFO,
                line=job.line,
                title=f"Job '{job.job_id}' uses '{job.runs_on}'",
                message="-latest runners change over time, which can break builds.",
                fix=f"Pin to specific version: ubuntu-22.04, windows-2022, etc.",
            ))


@rule("GA008", Severity.WARNING, "GITHUB_TOKEN or secrets in action inputs")
def check_token_in_inputs(wf: Workflow, findings: list[Finding]):
    """Check for GITHUB_TOKEN passed to third-party actions via with:."""
    for job in wf.jobs:
        for step in job.steps:
            if not step.uses or step.uses.startswith("./") or step.uses.startswith("actions/"):
                continue
            for k, v in step.with_.items():
                if "secrets.GITHUB_TOKEN" in v or "github.token" in v:
                    findings.append(Finding(
                        rule_id="GA008",
                        severity=Severity.WARNING,
                        line=step.line,
                        title=f"GITHUB_TOKEN passed to third-party action",
                        message=f"'{step.uses}' receives the repo token via '{k}'. "
                                f"A compromised action could misuse it.",
                        fix="Verify the action is trustworthy. Consider using a scoped PAT instead.",
                    ))
                elif "secrets." in v:
                    findings.append(Finding(
                        rule_id="GA008",
                        severity=Severity.WARNING,
                        line=step.line,
                        title=f"Secret passed to third-party action",
                        message=f"'{step.uses}' receives a secret via '{k}'. "
                                f"Ensure the action is trusted.",
                        fix="Pin the action to a SHA and review its source code.",
                    ))


@rule("GA009", Severity.INFO, "Self-hosted runner detected")
def check_self_hosted(wf: Workflow, findings: list[Finding]):
    """Flag self-hosted runners which have different security properties."""
    for job in wf.jobs:
        if "self-hosted" in job.runs_on.lower():
            findings.append(Finding(
                rule_id="GA009",
                severity=Severity.INFO,
                line=job.line,
                title=f"Job '{job.job_id}' runs on self-hosted runner",
                message="Self-hosted runners persist state between jobs. Secrets and artifacts may leak.",
                fix="Ensure runners are ephemeral, or use GitHub-hosted runners for sensitive workflows.",
            ))


@rule("GA010", Severity.ERROR, "Artifact upload without path restriction")
def check_artifact_upload(wf: Workflow, findings: list[Finding]):
    """Check for uploading sensitive paths as artifacts."""
    sensitive_paths = [".", "/", "~", "$HOME", "$GITHUB_WORKSPACE"]
    for job in wf.jobs:
        for step in job.steps:
            if "actions/upload-artifact" not in step.uses:
                continue
            path = step.with_.get("path", "")
            if path in sensitive_paths:
                findings.append(Finding(
                    rule_id="GA010",
                    severity=Severity.ERROR,
                    line=step.line,
                    title="Artifact uploads entire workspace",
                    message=f"Upload path '{path}' may include secrets, .git, and other sensitive files.",
                    fix="Specify only the files you need: path: dist/",
                ))


# ---------------------------------------------------------------------------
# Grading
# ---------------------------------------------------------------------------

def calculate_grade(findings: list[Finding]) -> tuple[int, str]:
    score = 100
    for f in findings:
        score -= SEVERITY_WEIGHT.get(f.severity, 0)
    score = max(0, score)
    if score >= 90: return score, "A"
    if score >= 80: return score, "B"
    if score >= 70: return score, "C"
    if score >= 60: return score, "D"
    return score, "F"


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

SEVERITY_SYM = {Severity.ERROR: "🔴", Severity.WARNING: "🟡", Severity.INFO: "ℹ️ "}
SEV_ORDER = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.INFO: 2}

BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
YEL = "\033[93m"
CYN = "\033[96m"
RST = "\033[0m"
SEV_COLOR = {Severity.ERROR: RED, Severity.WARNING: YEL, Severity.INFO: CYN}


def _color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def format_text(filepath: str, findings: list[Finding], score: int, grade: str,
                verbose: bool = False) -> str:
    c = _color()
    out = []
    hdr = f"ghaaudit v{__version__}"
    out.append(f"{BOLD}{hdr}{RST}" if c else hdr)
    out.append("=" * 60)
    out.append(f"File: {filepath}")

    if not findings:
        out.append(f"\n{'✅ No security issues found.' if not c else f'{BOLD}✅ No security issues found.{RST}'}")
        out.append(f"Grade: {grade} ({score}/100)")
        out.append("")
        return "\n".join(out)

    out.append("")
    for sev in (Severity.ERROR, Severity.WARNING, Severity.INFO):
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        sym = SEVERITY_SYM[sev]
        label = sev.value.upper() + "S"
        if c:
            out.append(f"{SEV_COLOR[sev]}{BOLD}{sym} {label} ({len(group)}){RST}")
        else:
            out.append(f"{sym} {label} ({len(group)})")
        out.append("-" * 60)
        for f in group:
            if c:
                out.append(f"  {SEV_COLOR[sev]}[{f.rule_id}]{RST} {f.title}")
                out.append(f"  {DIM}Line {f.line}: {f.message}{RST}")
                if verbose and f.fix:
                    for fl in f.fix.split("\n"):
                        out.append(f"  {DIM}  {fl}{RST}")
            else:
                out.append(f"  [{f.rule_id}] {f.title}")
                out.append(f"  Line {f.line}: {f.message}")
                if verbose and f.fix:
                    for fl in f.fix.split("\n"):
                        out.append(f"    {fl}")
            out.append("")

    out.append("=" * 60)
    g = f"Grade: {grade} ({score}/100)"
    out.append(f"{BOLD}{g}{RST}" if c else g)
    errs = sum(1 for f in findings if f.severity == Severity.ERROR)
    warns = sum(1 for f in findings if f.severity == Severity.WARNING)
    infos = sum(1 for f in findings if f.severity == Severity.INFO)
    out.append(f"Issues: {errs} errors, {warns} warnings, {infos} info")
    out.append("")
    return "\n".join(out)


def format_json(filepath: str, findings: list[Finding], score: int, grade: str) -> dict:
    return {
        "version": __version__,
        "file": filepath,
        "grade": grade,
        "score": score,
        "findings": [f.to_dict() for f in findings],
        "summary": {
            "total": len(findings),
            "errors": sum(1 for f in findings if f.severity == Severity.ERROR),
            "warnings": sum(1 for f in findings if f.severity == Severity.WARNING),
            "info": sum(1 for f in findings if f.severity == Severity.INFO),
        },
    }


# ---------------------------------------------------------------------------
# Main lint function
# ---------------------------------------------------------------------------

def lint_workflow(content: str, ignore_rules: set[str] | None = None,
                  min_severity: Severity = Severity.INFO) -> tuple[list[Finding], int, str]:
    ignore_rules = ignore_rules or set()
    wf = parse_workflow(content)
    all_findings: list[Finding] = []
    for rid, rinfo in RULES.items():
        if rid not in ignore_rules:
            rinfo["fn"](wf, all_findings)
    findings = [f for f in all_findings if SEV_ORDER[f.severity] <= SEV_ORDER[min_severity]]
    findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.line))
    score, grade = calculate_grade(all_findings)
    return findings, score, grade


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def list_rules() -> str:
    out = ["ghaaudit rules:", ""]
    for rid in sorted(RULES):
        r = RULES[rid]
        out.append(f"  {rid} [{r['severity'].value.upper():7s}] {r['title']}")
    out.append(f"\nTotal: {len(RULES)} rules")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ghaaudit",
        description="GitHub Actions workflow security auditor. Zero dependencies.",
    )
    parser.add_argument("files", nargs="*", default=[])
    parser.add_argument("--scan-dir", "-d", help="Scan directory for workflow files")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--check", nargs="?", const="B", default=None, metavar="GRADE")
    parser.add_argument("--severity", choices=["error", "warning", "info"], default="info")
    parser.add_argument("--ignore", default="")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--version", action="version", version=f"ghaaudit {__version__}")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(list_rules())
        return 0

    ignore = set(r.strip().upper() for r in args.ignore.split(",") if r.strip())
    min_sev = Severity(args.severity)

    # Collect files
    files = list(args.files)
    if args.scan_dir:
        for ext in ("*.yml", "*.yaml"):
            files.extend(sorted(glob.glob(os.path.join(args.scan_dir, ext))))

    if not files:
        # Auto-detect
        default = ".github/workflows"
        if os.path.isdir(default):
            for ext in ("*.yml", "*.yaml"):
                files.extend(sorted(glob.glob(os.path.join(default, ext))))
        if not files:
            parser.print_help()
            return 0

    exit_code = 0
    json_results = []

    for fp in files:
        if not os.path.isfile(fp):
            print(f"Error: {fp} not found", file=sys.stderr)
            exit_code = 1
            continue
        with open(fp, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        findings, score, grade = lint_workflow(content, ignore, min_sev)

        if args.format == "json":
            json_results.append(format_json(fp, findings, score, grade))
        else:
            print(format_text(fp, findings, score, grade, args.verbose))

        if args.check:
            grade_ord = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}
            if grade_ord.get(grade, 4) > grade_ord.get(args.check.upper(), 1):
                exit_code = 1

    if args.format == "json":
        out = json_results[0] if len(json_results) == 1 else json_results
        print(json.dumps(out, indent=2))

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
