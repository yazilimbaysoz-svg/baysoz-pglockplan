"""Deterministic text, JSON, and SARIF 2.1.0 report renderers.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from typing import Any

from .model import Analysis, Finding, Severity

VERSION = "1.0.0"
ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
HOMEPAGE = "https://github.com/yazilimbaysoz-svg/baysoz-pglockplan"


def _sarif_level(sev: Severity) -> str:
    if sev >= Severity.HIGH:
        return "error"
    if sev == Severity.MEDIUM:
        return "warning"
    return "note"


def _finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "rule_id": f.rule_id,
        "title": f.title,
        "severity": f.severity.label,
        "message": f.message,
        "location": f"{f.span.file}:{f.span.line}:{f.span.column}",
        "remediation": f.remediation,
        "witness": f.witness,
        "fingerprints": f.fingerprints,
    }


def to_json(analysis: Analysis) -> str:
    payload = {
        "tool": "baysoz-pglockplan",
        "version": VERSION,
        "attribution": ATTRIBUTION,
        "project": analysis.project,
        "verdict": analysis.verdict,
        "risk_score": analysis.risk_score,
        "summary": analysis.state_summary,
        "findings": [_finding_dict(f) for f in analysis.findings],
        "release_plan": [
            {
                "phase": s.phase,
                "order": s.order,
                "location": f"{s.file}:{s.line}",
                "statement": s.statement,
                "lock_mode": s.lock_mode,
                "hold_estimate_s": s.hold_estimate_s,
                "verification_sql": s.verification_sql,
            }
            for s in analysis.steps
        ],
        "lock_queue": [
            {
                "request": e.statement_line,
                "wait_seconds": e.wait_seconds,
                "granted": e.granted,
                "blocking_sessions": list(e.blocking_sessions),
                "cascaded_waiters": list(e.cascaded_waiters),
                "reason": e.reason,
            }
            for e in analysis.queue_events
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True)


def to_sarif(analysis: Analysis) -> str:
    rules: dict[str, dict[str, Any]] = {}
    for f in analysis.findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title.replace(" ", "").replace("/", ""),
                "shortDescription": {"text": f.title},
                "helpUri": HOMEPAGE + "#rules",
                "properties": {"tags": ["security", "reliability", "postgresql", "ci"]},
            }
    results: list[dict[str, Any]] = []
    for f in analysis.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.span.file},
                            "region": {
                                "startLine": max(1, f.span.line),
                                "startColumn": max(1, f.span.column),
                                "endLine": max(1, f.span.end_line),
                                "endColumn": max(1, f.span.end_column),
                            },
                        }
                    }
                ],
                "partialFingerprints": f.fingerprints,
                "properties": {
                    "severity": f.severity.label,
                    "remediation": f.remediation,
                    "witness": f.witness,
                    "attribution": ATTRIBUTION,
                },
            }
        )
    payload = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-pglockplan",
                        "version": VERSION,
                        "informationUri": HOMEPAGE,
                        "organization": ATTRIBUTION,
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "results": results,
                "properties": {
                    "verdict": analysis.verdict,
                    "risk_score": analysis.risk_score,
                    "project": analysis.project,
                    "attribution": ATTRIBUTION,
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True)


def to_text(analysis: Analysis) -> str:
    lines: list[str] = [
        f"baysoz-pglockplan {VERSION} — {ATTRIBUTION}",
        f"project={analysis.project} verdict={analysis.verdict} "
        f"risk_score={analysis.risk_score} findings={len(analysis.findings)}",
        f"effective_lock_timeout_ms={analysis.state_summary.get('final_lock_timeout_ms')} "
        f"effective_statement_timeout_ms={analysis.state_summary.get('final_statement_timeout_ms')}",
        "",
    ]
    if analysis.findings:
        lines.append("FINDINGS")
        for f in analysis.findings:
            lines.append(
                f"  [{f.rule_id}] {f.severity.label.upper():8s} "
                f"{f.span.file}:{f.span.line}:{f.span.column} — {f.message}"
            )
            lines.append(f"      fix: {f.remediation}")
    else:
        lines.append("FINDINGS: none (all deterministic gates passed)")
    lines.append("")
    lines.append("RELEASE PLAN")
    for s in analysis.steps:
        hold = f"{s.hold_estimate_s:.3f}s" if s.hold_estimate_s is not None else "unknown"
        lines.append(
            f"  {s.order:03d} {s.phase:9s} {s.file}:{s.line} "
            f"lock={s.lock_mode if s.lock_mode is not None else 'UNKNOWN':22s} "
            f"hold~={hold:>9s} {s.statement[:96]}"
        )
        if s.verification_sql:
            lines.append(f"       verify: {' '.join(s.verification_sql.split())}")
    if analysis.queue_events:
        lines.append("")
        lines.append("LOCK QUEUE SIMULATION")
        for e in analysis.queue_events:
            status = "GRANTED" if e.granted else "BLOCKED"
            lines.append(
                f"  {status:7s} wait={e.wait_seconds:.3f}s {e.statement_line} :: {e.reason}"
            )
    lines.append("")
    lines.append(f"Attribution: {ATTRIBUTION}")
    return "\n".join(lines)
