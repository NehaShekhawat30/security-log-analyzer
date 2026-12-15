"""
correlation.py - Deterministic multi-event security correlation.

This module turns parsed log entries into explainable incident findings.
It is intentionally offline: no IP reputation lookups, external APIs, or
claims that a pattern proves compromise. Findings include evidence and
MITRE ATT&CK references so an analyst can validate each alert.
"""

from collections import defaultdict
from dataclasses import asdict, dataclass
import re


SUCCESS_LOGIN = re.compile(
    r"(accepted\s+(password|publickey)|login\s+successful|"
    r"authenticated\s+successfully|successful\s+login)",
    re.IGNORECASE,
)
PRIVILEGE_ESCALATION = re.compile(
    r"(sudo:.*command=|added\s+to\s+(the\s+)?sudoers|"
    r"privilege\s+escalation|setuid|setgid)",
    re.IGNORECASE,
)
WEB_PROBE = re.compile(
    r"(\.\./|%2e%2e%2f|/\.env(?:\s|$)|"
    r"union\s+select|<script|wp-admin|/phpmyadmin)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class IncidentFinding:
    """One explainable security finding grouped by source IP."""

    source_ip: str
    finding_type: str
    title: str
    severity: str
    risk_score: int
    confidence: str
    mitre_techniques: tuple
    evidence: tuple
    recommendation: str

    def to_dict(self):
        """Return a JSON-serializable representation."""
        result = asdict(self)
        result["mitre_techniques"] = list(self.mitre_techniques)
        result["evidence"] = list(self.evidence)
        return result


def _severity(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def correlate_incidents(entries, failed_login_threshold=5, web_probe_threshold=5):
    """
    Correlate related events by source IP and return explainable findings.

    The input order is preserved when checking whether a successful login
    follows failed attempts. This is a heuristic for triage, not proof of
    compromise. Entries without a source IP are excluded from correlation.
    """
    if failed_login_threshold < 1 or web_probe_threshold < 1:
        raise ValueError("Correlation thresholds must be positive integers")

    grouped = defaultdict(list)
    for entry in entries:
        if entry and entry.ip_address:
            grouped[entry.ip_address].append(entry)

    findings = []
    for source_ip, ip_entries in sorted(grouped.items()):
        failed = [e for e in ip_entries if e.event_type == "failed_login"]
        successful = [e for e in ip_entries if SUCCESS_LOGIN.search(e.raw_line)]
        escalations = [e for e in ip_entries if PRIVILEGE_ESCALATION.search(e.raw_line)]
        probes = [e for e in ip_entries if WEB_PROBE.search(e.raw_line)]

        evidence = []
        techniques = []
        score = 0
        finding_types = []

        if len(failed) >= failed_login_threshold:
            score += 45
            finding_types.append("credential_attack")
            techniques.append("T1110")
            evidence.append(
                f"{len(failed)} failed login attempts; lines "
                f"{', '.join(str(e.line_number) for e in failed[:10])}"
            )

            # Only call it a possible compromise if a success appears later
            # in the same ordered source-IP event stream.
            last_failure_index = max(ip_entries.index(e) for e in failed)
            if any(ip_entries.index(e) > last_failure_index for e in successful):
                score += 40
                finding_types.append("success_after_failures")
                techniques.append("T1078")
                success = next(
                    e for e in successful
                    if ip_entries.index(e) > last_failure_index
                )
                evidence.append(
                    f"Successful authentication appears after the failed-login "
                    f"burst at line {success.line_number}"
                )

        if escalations:
            score += 45
            finding_types.append("privilege_escalation")
            techniques.append("T1548")
            evidence.append(
                f"Privilege-related activity at lines "
                f"{', '.join(str(e.line_number) for e in escalations[:10])}"
            )

        if len(probes) >= web_probe_threshold:
            score += 35
            finding_types.append("web_attack_probe")
            techniques.append("T1190")
            evidence.append(
                f"{len(probes)} web-probe indicators; lines "
                f"{', '.join(str(e.line_number) for e in probes[:10])}"
            )

        if not finding_types:
            continue

        score = min(score, 100)
        if "success_after_failures" in finding_types and "privilege_escalation" in finding_types:
            title = "Possible account compromise with privilege escalation"
            recommendation = (
                "Validate the authentication and sudo audit trail, disable or "
                "rotate the affected account credentials if unauthorized, and "
                "review actions performed by the account."
            )
        elif "success_after_failures" in finding_types:
            title = "Successful login following a failed-login burst"
            recommendation = (
                "Verify the login with the account owner, inspect the session "
                "and subsequent activity, and rotate credentials if unrecognized."
            )
        elif "privilege_escalation" in finding_types:
            title = "Potential privilege escalation activity"
            recommendation = (
                "Review the command, account group changes, and sudo logs; "
                "confirm the action was authorized."
            )
        elif "web_attack_probe" in finding_types:
            title = "Repeated web attack probe indicators"
            recommendation = (
                "Review web server and WAF logs, validate exposed routes, and "
                "check whether any probe received a successful response."
            )
        else:
            title = "Repeated failed authentication attempts"
            recommendation = (
                "Apply rate limiting or temporary account protections and "
                "review authentication logs for targeted accounts."
            )

        findings.append(
            IncidentFinding(
                source_ip=source_ip,
                finding_type="+".join(finding_types),
                title=title,
                severity=_severity(score),
                risk_score=score,
                confidence="high" if score >= 80 else "medium",
                mitre_techniques=tuple(dict.fromkeys(techniques)),
                evidence=tuple(evidence),
                recommendation=recommendation,
            )
        )

    return sorted(findings, key=lambda item: (-item.risk_score, item.source_ip))
