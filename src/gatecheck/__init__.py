"""gatecheck - CI security gate effectiveness auditor.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("GC001", 'continue-on-error on security step', "critical", 'step named scan/audit/lint is marked continue-on-error'),
    Rule("GC002", 'swallowed exit with true', "high", 'command pipes result into `|| true`, hiding failure'),
    Rule("GC003", 'gate disabled by input', "high", 'fail-on set to none disables the threshold'),
    Rule("GC004", 'no security step at all', "medium", 'workflow has no scan/audit step'),
)
RULE_BY_ID = {r.id: r for r in RULES}


_SEC_HINT = ("scan", "audit", "lint", "secret", "sast", "check")


def audit_text(text: str, source: str = "ci.yml") -> Report:
    lines = text.splitlines()
    findings = []
    security_steps = 0
    current_is_security = False
    for i, raw in enumerate(lines, 1):
        low = raw.lower()
        if re.search(r"-\s*name\s*:", low):
            current_is_security = any(h in low for h in _SEC_HINT)
            if current_is_security:
                security_steps += 1
        if current_is_security and "continue-on-error: true" in low:
            findings.append(make(RULE_BY_ID, source, i, "GC001", raw.strip()))
        if any(h in low for h in _SEC_HINT) and ("|| true" in low or "| true" in low):
            findings.append(make(RULE_BY_ID, source, i, "GC002", raw.strip()))
        if "fail-on none" in low or "fail_on: none" in low:
            findings.append(make(RULE_BY_ID, source, i, "GC003", raw.strip()))
    if security_steps == 0:
        findings.append(make(RULE_BY_ID, source, 1, "GC004", "workflow has no security step"))
    return build_report(findings, scanned=len(lines))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
